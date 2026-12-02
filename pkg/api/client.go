package api

import (
	"bytes"
	"crypto/aes"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lagofast/lagofast-vpn/pkg/model"
)

const (
	DefaultBaseURL = "https://cbs.lagofast.com"
	UserAgent      = "Pixel7/14/34/web_m/LagoFast-Mobile-Android/2.2.0.0/c7a544b6-7917-488b-b892-06b297b1028b/en"
)

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	Token      string
	Account    string
	UID        string

	memoMu sync.Mutex
	memo   map[string]*memoEntry
}

// memoTTL bounds how long per-user API responses are reused. A single connect
// needs the same node list and acct_detail_all response several times within
// a few seconds; anything older is refetched.
const memoTTL = 60 * time.Second

type memoEntry struct {
	done chan struct{}
	val  interface{}
	err  error
	at   time.Time
}

// memoize returns a cached result for key, shares one in-flight request between
// concurrent callers, and never caches errors.
func (c *Client) memoize(key string, fn func() (interface{}, error)) (interface{}, error) {
	c.memoMu.Lock()
	if c.memo == nil {
		c.memo = make(map[string]*memoEntry)
	}
	if e, ok := c.memo[key]; ok {
		select {
		case <-e.done:
			if e.err == nil && time.Since(e.at) < memoTTL {
				c.memoMu.Unlock()
				return e.val, nil
			}
		default:
			c.memoMu.Unlock()
			<-e.done
			return e.val, e.err
		}
	}
	e := &memoEntry{done: make(chan struct{})}
	c.memo[key] = e
	c.memoMu.Unlock()

	e.val, e.err = fn()
	e.at = time.Now()
	close(e.done)

	if e.err != nil {
		c.memoMu.Lock()
		if c.memo[key] == e {
			delete(c.memo, key)
		}
		c.memoMu.Unlock()
	}
	return e.val, e.err
}

func NewClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	return &Client{
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (c *Client) SetToken(token, uid string) {
	c.Token = token
	c.UID = uid
	c.memoMu.Lock()
	c.memo = nil
	c.memoMu.Unlock()
}

func (c *Client) doRequest(method, path string, query url.Values, body interface{}) ([]byte, error) {
	return c.doRequestAuth(method, path, query, body, true)
}

// doRequestAuth is doRequest with control over whether the saved login credential
// is attached. Anonymous calls (e.g. polling a sign-in state) must not leak an old
// session token to endpoints that don't need it.
func (c *Client) doRequestAuth(method, path string, query url.Values, body interface{}, withToken bool) ([]byte, error) {
	reqURL := c.BaseURL + path
	if len(query) > 0 {
		reqURL += "?" + query.Encode()
	}

	var bodyReader io.Reader
	if body != nil {
		jsonBytes, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(jsonBytes)
	}

	req, err := http.NewRequest(method, reqURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create http request: %w", err)
	}

	req.Header.Set("User-Agent", UserAgent)
	// The third_party_login service validates "Useragent" (the web client's header)
	// and rejects requests where neither it nor User-Agent has the app format.
	req.Header.Set("Useragent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Client-Language", "en")
	req.Header.Set("Saas-App-Id", "LG_ANDROID")
	req.Header.Set("Saas-Product-Line", "LG")
	req.Header.Set("Saas-Platform", "android")
	if withToken && c.Token != "" {
		req.Header.Set("Login-Credential", c.Token)
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return respBytes, &HTTPError{Status: resp.StatusCode, Body: string(respBytes)}
	}

	return respBytes, nil
}

// HTTPError is a non-2xx response from the LagoFast API.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("http error %d: %s", e.Status, e.Body) }

// IsUnauthorized reports whether err means the login credential was rejected or expired.
func IsUnauthorized(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && (he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden)
}

// HashPassword generates MD5 hash if the API expects hashed password
func HashPassword(pwd string) string {
	h := md5.New()
	h.Write([]byte(pwd))
	return hex.EncodeToString(h.Sum(nil))
}

// Login authenticates with LagoFast / Qiyou backend
func (c *Client) Login(account, password string) (*model.UserSession, error) {
	body := map[string]interface{}{
		"account":  account,
		"password": HashPassword(password),
	}

	respBytes, err := c.doRequest(http.MethodPost, "/api/common_bll/v1/member/action/pwd_login", nil, body)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"msg"`
		Data    struct {
			Token      string `json:"token"`
			UID        string `json:"uid"`
			Account    string `json:"account"`
			Nickname   string `json:"nickname"`
			ExpireTime int64  `json:"expire_time"`
		} `json:"data"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse login response: %w", err)
	}

	if resp.Code != 0 && resp.Code != 200 {
		return nil, fmt.Errorf("login failed (code %d): %s", resp.Code, resp.Message)
	}

	session := &model.UserSession{
		UID:        resp.Data.UID,
		Account:    resp.Data.Account,
		Token:      resp.Data.Token,
		Nickname:   resp.Data.Nickname,
		ExpireTime: resp.Data.ExpireTime,
	}

	c.SetToken(session.Token, session.UID)
	c.Account = session.Account
	return session, nil
}

// LoginWithToken validates an existing Login-Credential token and fetches user details
func (c *Client) LoginWithToken(token string) (*model.UserSession, error) {
	c.SetToken(token, "")
	respBytes, err := c.doRequest(http.MethodGet, "/api/common_bll/v1/member/detail", nil, nil)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	var resp struct {
		Code       int    `json:"code"`
		Message    string `json:"msg"`
		UID        string `json:"uid"`
		Account    string `json:"account"`
		MemberName string `json:"member_name"`
		Nickname   string `json:"nickname"`
		Email      string `json:"email"`
		ExpireTime int64  `json:"expire_time"`
		IsVIP      bool   `json:"is_vip"`
		Data       struct {
			UID        string `json:"uid"`
			Account    string `json:"account"`
			MemberName string `json:"member_name"`
			Nickname   string `json:"nickname"`
			Email      string `json:"email"`
			ExpireTime int64  `json:"expire_time"`
			IsVIP      bool   `json:"is_vip"`
		} `json:"data"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("token validation failed: unexpected response: %w", err)
	}

	uid := resp.UID
	if uid == "" {
		uid = resp.Data.UID
	}
	if uid == "" {
		// A 200 without a member UID is not a confirmed login; don't save it as one.
		return nil, fmt.Errorf("token validation failed: response has no member uid")
	}
	email := resp.Email
	if email == "" {
		email = resp.Data.Email
	}
	account := resp.Account
	if account == "" {
		account = resp.MemberName
	}
	if account == "" {
		account = resp.Data.Account
	}
	if account == "" {
		account = resp.Data.MemberName
	}
	nickname := resp.Nickname
	if nickname == "" {
		nickname = resp.Data.Nickname
	}
	expireTime := resp.ExpireTime
	if expireTime == 0 {
		expireTime = resp.Data.ExpireTime
	}
	isVIP := resp.IsVIP || resp.Data.IsVIP

	session := &model.UserSession{
		UID:        uid,
		Account:    account,
		Email:      email,
		Token:      token,
		Nickname:   nickname,
		ExpireTime: expireTime,
		IsVIP:      isVIP,
	}
	c.SetToken(token, session.UID)
	c.Account = session.Account
	return session, nil
}

// LoginWithGoogle authenticates using a Google ID token JWT
func (c *Client) LoginWithGoogle(credential string) (*model.UserSession, error) {
	body := map[string]string{
		"credential": credential,
	}

	respBytes, err := c.doRequest(http.MethodPost, "/api/third_party_login/v1/member/google/jwt_login", nil, body)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Success bool `json:"success"`
		Result  struct {
			LoginCredential string `json:"login_credential"`
			UID             string `json:"uid"`
			Account         string `json:"account"`
			Nickname        string `json:"nickname"`
			ExpireTime      int64  `json:"expire_time"`
		} `json:"result"`
		ErrorMsg string `json:"error_msg"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse google login response: %w", err)
	}

	token := resp.Result.LoginCredential
	if token == "" {
		return nil, fmt.Errorf("google login failed: %s", resp.ErrorMsg)
	}

	session := &model.UserSession{
		UID:        resp.Result.UID,
		Account:    resp.Result.Account,
		Token:      token,
		Nickname:   resp.Result.Nickname,
		ExpireTime: resp.Result.ExpireTime,
	}

	c.SetToken(session.Token, session.UID)
	c.Account = session.Account
	return session, nil
}

// GetGameList searches or lists available games
func (c *Client) GetGameList(keyword string) ([]model.GameItem, error) {
	q := url.Values{}
	path := "/api/common_bll/v1/games/mobile_game_list/search/by_keyword"
	if keyword == "" {
		keyword = "war"
	}
	q.Set("keyword", keyword)
	q.Set("app_type", "android")

	respBytes, err := c.doRequest(http.MethodGet, path, q, nil)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Games []struct {
			GameID   int    `json:"game_id"`
			EnName   string `json:"en_name"`
			CnName   string `json:"cn_name"`
			GameIcon string `json:"game_icon"`
			AppName  string `json:"app_name"`
		} `json:"games"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse game list: %w", err)
	}

	var games []model.GameItem
	for _, item := range resp.Games {
		name := item.EnName
		if name == "" {
			name = item.CnName
		}
		games = append(games, model.GameItem{
			GameID:   item.GameID,
			GameName: name,
			IconURL:  item.GameIcon,
			Package:  item.AppName,
		})
	}
	return games, nil
}

// GetGameNodes retrieves node acceleration endpoints for a game
func (c *Client) GetGameNodes(gameID int) ([]model.NodeItem, error) {
	// Query default zone first
	zonesToQuery := []int{0}
	if gameID == 54758 {
		// Where Winds Meet popular zones: SEA (45983), Japan (46143), HK (14140), US West (46543)
		zonesToQuery = append(zonesToQuery, 45983, 46143, 14140, 46543)
	}

	var allNodes []model.NodeItem
	seenNodes := make(map[int]bool)
	var fetchErr error

	for _, zoneID := range zonesToQuery {
		q := url.Values{}
		q.Set("app_no", fmt.Sprintf("%d", gameID))
		q.Set("accelerate_object_no", fmt.Sprintf("%d", zoneID))
		q.Set("client_type", "20")

		respBytes, err := c.doRequest(http.MethodGet, "/api/accelerate_bff/v2/acct_object/node", q, nil)
		if err != nil {
			fetchErr = err
			continue
		}

		var resp struct {
			NodeMap map[string][]struct {
				NodeNo          int    `json:"node_no"`
				NodeName        string `json:"node_name"`
				PublicIP        string `json:"public_ip"`
				SupportProtocol string `json:"support_protocol"`
				PingPorts       []int  `json:"ping_ports"`
				GroupID         int    `json:"group_id"`
			} `json:"node_map"`
		}

		if err := json.Unmarshal(respBytes, &resp); err != nil {
			fetchErr = fmt.Errorf("failed to parse node json: %w", err)
			continue
		}

		for zoneName, nodeList := range resp.NodeMap {
			for _, n := range nodeList {
				if seenNodes[n.NodeNo] {
					continue
				}
				seenNodes[n.NodeNo] = true

				port := 9993
				if len(n.PingPorts) > 0 {
					port = n.PingPorts[0]
				}

				allNodes = append(allNodes, model.NodeItem{
					NodeID:   n.NodeNo,
					GroupID:  n.GroupID,
					NodeName: n.NodeName,
					NodeIP:   n.PublicIP,
					Port:     port,
					Country:  strings.ToUpper(zoneName),
				})
			}
		}
	}

	if len(allNodes) == 0 && fetchErr != nil {
		return nil, fmt.Errorf("failed to retrieve game nodes: %w", fetchErr)
	}

	return allNodes, nil
}

// PingNode measures UDP echo round-trip time to a LagoFast relay node
func PingNode(ip string, port int, timeout time.Duration) (time.Duration, error) {
	if port <= 0 {
		port = 9993
	}
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err
	}

	probe := []byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	start := time.Now()
	_, err = conn.Write(probe)
	if err != nil {
		return 0, err
	}

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	if n < 8 {
		return 0, fmt.Errorf("response too short: %d bytes", n)
	}

	rtt := time.Since(start)
	return rtt, nil
}

// GetGameNodesForZone queries candidate nodes specifically for the target zone.
// Results are memoized (see memoTTL); callers must not modify the returned slice.
func (c *Client) GetGameNodesForZone(gameID, zoneID int) ([]model.NodeItem, error) {
	v, err := c.memoize(fmt.Sprintf("nodes/%d/%d", gameID, zoneID), func() (interface{}, error) {
		return c.fetchGameNodesForZone(gameID, zoneID)
	})
	nodes, _ := v.([]model.NodeItem)
	return nodes, err
}

func (c *Client) fetchGameNodesForZone(gameID, zoneID int) ([]model.NodeItem, error) {
	if zoneID <= 0 {
		return c.GetGameNodes(gameID)
	}

	q := url.Values{}
	q.Set("app_no", fmt.Sprintf("%d", gameID))
	q.Set("accelerate_object_no", fmt.Sprintf("%d", zoneID))
	q.Set("client_type", "20")

	respBytes, err := c.doRequest(http.MethodGet, "/api/accelerate_bff/v2/acct_object/node", q, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch nodes for zone %d: %w", zoneID, err)
	}

	var resp struct {
		NodeMap map[string][]struct {
			NodeNo          int    `json:"node_no"`
			NodeName        string `json:"node_name"`
			PublicIP        string `json:"public_ip"`
			SupportProtocol string `json:"support_protocol"`
			PingPorts       []int  `json:"ping_ports"`
			GroupID         int    `json:"group_id"`
		} `json:"node_map"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("failed to parse node json: %w", err)
	}

	var nodes []model.NodeItem
	seenNodes := make(map[int]bool)

	for zoneName, nodeList := range resp.NodeMap {
		for _, n := range nodeList {
			if seenNodes[n.NodeNo] {
				continue
			}
			seenNodes[n.NodeNo] = true
			port := 9993
			if len(n.PingPorts) > 0 {
				port = n.PingPorts[0]
			}
			nodes = append(nodes, model.NodeItem{
				NodeID:   n.NodeNo,
				GroupID:  n.GroupID,
				NodeName: n.NodeName,
				NodeIP:   n.PublicIP,
				Port:     port,
				Country:  zoneName,
			})
		}
	}

	if len(nodes) == 0 {
		return c.GetGameNodes(gameID)
	}

	return nodes, nil
}

// SelectOptimalNodeForZone benchmarks only the candidate nodes for the chosen game zone
func (c *Client) SelectOptimalNodeForZone(gameID, zoneID int) (*model.NodeItem, time.Duration, error) {
	nodes, err := c.GetGameNodesForZone(gameID, zoneID)
	if err != nil {
		return nil, 0, err
	}
	return c.benchmarkNodes(nodes)
}

// SelectOptimalNode queries all candidate nodes for a game and selects the lowest RTT node via parallel UDP ping
func (c *Client) SelectOptimalNode(gameID int) (*model.NodeItem, time.Duration, error) {
	nodes, err := c.GetGameNodes(gameID)
	if err != nil {
		return nil, 0, err
	}
	return c.benchmarkNodes(nodes)
}

// durationMs converts to fractional milliseconds. Duration.Milliseconds()
// truncates, which zeroes sub-millisecond jitter and erases the 1-3 ms gaps
// that separate competing relay nodes in the same region.
func durationMs(d time.Duration) float64 {
	return float64(d) / float64(time.Millisecond)
}

func scoreNodeSamples(samples []time.Duration, totalProbes int) (medianRTT time.Duration, score float64, ok bool) {
	if len(samples) == 0 || totalProbes < 1 {
		return 0, 0, false
	}
	lossRate := float64(totalProbes-len(samples)) / float64(totalProbes)
	if lossRate > 0.4 {
		return 0, 0, false
	}

	sorted := append([]time.Duration(nil), samples...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	medianRTT = sorted[len(sorted)/2]
	maxRTT := sorted[len(sorted)-1]

	var jitterSum time.Duration
	for _, s := range sorted {
		diff := s - medianRTT
		if diff < 0 {
			diff = -diff
		}
		jitterSum += diff
	}
	jitter := jitterSum / time.Duration(len(sorted))

	score = durationMs(medianRTT) + 2.5*durationMs(jitter) + 0.5*durationMs(maxRTT-medianRTT) + (lossRate * 150.0)
	return medianRTT, score, true
}

func probeNodeUDP(ip string, port, count, maxConsecMisses, maxTotalMisses int, interval, timeout time.Duration) []time.Duration {
	if port <= 0 {
		port = 9993
	}
	if count < 1 {
		return nil
	}
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	probe := []byte{0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
	var buf [64]byte
	samples := make([]time.Duration, 0, count)
	consecMisses := 0
	totalMisses := 0

	for p := 0; p < count; p++ {
		if p > 0 && interval > 0 {
			time.Sleep(interval)
		}
		if consecMisses > 0 {
			// Drain any delayed packet from a prior timed-out probe before timing the next one.
			_ = conn.SetReadDeadline(time.Now())
			for {
				if _, rerr := conn.Read(buf[:]); rerr != nil {
					break
				}
			}
		}
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			break
		}
		start := time.Now()
		if _, err := conn.Write(probe); err != nil {
			consecMisses++
			totalMisses++
			if (maxConsecMisses > 0 && consecMisses >= maxConsecMisses) || (maxTotalMisses > 0 && totalMisses >= maxTotalMisses) {
				break
			}
			continue
		}
		n, err := conn.Read(buf[:])
		if err != nil || n < 8 {
			consecMisses++
			totalMisses++
			if (maxConsecMisses > 0 && consecMisses >= maxConsecMisses) || (maxTotalMisses > 0 && totalMisses >= maxTotalMisses) {
				break
			}
			continue
		}
		rtt := time.Since(start)
		if rtt > 0 {
			samples = append(samples, rtt)
			consecMisses = 0
		}
	}
	return samples
}

func (c *Client) benchmarkNodes(nodes []model.NodeItem) (*model.NodeItem, time.Duration, error) {
	if len(nodes) == 0 {
		return nil, 0, fmt.Errorf("no candidate nodes found")
	}

	type nodeBenchmark struct {
		node      model.NodeItem
		medianRTT time.Duration
		score     float64
		ok        bool
	}

	results := make(chan nodeBenchmark, len(nodes))
	var wg sync.WaitGroup

	sem := make(chan struct{}, 15)
	const (
		probeCount      = 6
		maxConsecMisses = 2
		maxTotalMisses  = 3
		probeInterval   = 80 * time.Millisecond
		probeTimeout    = 500 * time.Millisecond
	)

	for _, n := range nodes {
		wg.Add(1)
		go func(node model.NodeItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			samples := probeNodeUDP(node.NodeIP, node.Port, probeCount, maxConsecMisses, maxTotalMisses, probeInterval, probeTimeout)
			med, score, ok := scoreNodeSamples(samples, probeCount)
			results <- nodeBenchmark{
				node:      node,
				medianRTT: med,
				score:     score,
				ok:        ok,
			}
		}(n)
	}

	wg.Wait()
	close(results)

	var validNodes []nodeBenchmark
	for res := range results {
		if !res.ok {
			continue
		}
		validNodes = append(validNodes, res)
	}

	if len(validNodes) == 0 {
		first := nodes[0]
		return &first, 0, fmt.Errorf("all nodes failed stability benchmark, falling back to %s (%s)", first.NodeName, first.NodeIP)
	}

	sort.Slice(validNodes, func(i, j int) bool {
		if validNodes[i].score != validNodes[j].score {
			return validNodes[i].score < validNodes[j].score
		}
		return validNodes[i].medianRTT < validNodes[j].medianRTT
	})

	best := validNodes[0]
	return &best.node, best.medianRTT, nil
}

// DecryptAcctPassword decrypts the AES-128-ECB encrypted password returned by acct_detail_all
func DecryptAcctPassword(uid, encHex string) (string, error) {
	if encHex == "" {
		return "", errors.New("empty encrypted password")
	}
	ciphertext, err := hex.DecodeString(encHex)
	if err != nil {
		return "", fmt.Errorf("invalid hex ciphertext: %w", err)
	}

	uidMD5 := md5.Sum([]byte(uid))
	keyHex := hex.EncodeToString(uidMD5[:])
	if len(keyHex) < 16 {
		return "", errors.New("invalid key length")
	}
	key := []byte(keyHex[:16])

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext is not a multiple of the block size")
	}

	plaintext := make([]byte, len(ciphertext))
	for bs, be := 0, aes.BlockSize; bs < len(ciphertext); bs, be = bs+aes.BlockSize, be+aes.BlockSize {
		block.Decrypt(plaintext[bs:be], ciphertext[bs:be])
	}

	// Trim trailing null bytes and unprintable padding
	clean := bytes.TrimRight(plaintext, "\x00")
	return string(clean), nil
}

// GetAcctDetailAll retrieves acceleration credentials and parameters for a specific game and zone.
// Results are memoized (see memoTTL); callers must not modify the returned value.
func (c *Client) GetAcctDetailAll(gameID, zoneID int) (*model.AcctDetailAllResponse, error) {
	v, err := c.memoize(fmt.Sprintf("acct/%d/%d", gameID, zoneID), func() (interface{}, error) {
		return c.fetchAcctDetailAll(gameID, zoneID)
	})
	detail, _ := v.(*model.AcctDetailAllResponse)
	return detail, err
}

func (c *Client) fetchAcctDetailAll(gameID, zoneID int) (*model.AcctDetailAllResponse, error) {
	q := url.Values{}
	q.Set("app_no", fmt.Sprintf("%d", gameID))
	q.Set("accelerate_object_no", fmt.Sprintf("%d", zoneID))
	q.Set("client_type", "20")
	q.Set("crypto_method", "AES-ECB")

	respBytes, err := c.doRequest(http.MethodGet, "/api/accelerate_bff/v1/mobile/acct_object/acct_detail_all", q, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch acct_detail_all: %w", err)
	}

	var detail model.AcctDetailAllResponse
	if err := json.Unmarshal(respBytes, &detail); err != nil {
		return nil, fmt.Errorf("failed to parse acct_detail_all response: %w", err)
	}

	return &detail, nil
}

func (c *Client) extractZonePingIPs(gameID, zoneID int, addSubnet func(string)) {
	detailURL := fmt.Sprintf("/api/common_bll/v2/games/mobile_game_list/%d/detail", gameID)
	q := url.Values{}
	q.Set("version", "2.2.0.0")
	q.Set("client_type", "20")
	respBytes, err := c.doRequest(http.MethodGet, detailURL, q, nil)
	if err != nil {
		return
	}

	var resp struct {
		Data struct {
			ZoneInfo []struct {
				ID         int         `json:"id"`
				ZoneID     interface{} `json:"zone_id"`
				PingIPList []string    `json:"ping_ip_list"`
				Child      []struct {
					ID         int         `json:"id"`
					ZoneID     interface{} `json:"zone_id"`
					PingIPList []string    `json:"ping_ip_list"`
				} `json:"child"`
			} `json:"zone_info"`
		} `json:"data"`
	}

	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return
	}

	parseZoneID := func(v interface{}, fallbackID int) string {
		if v == nil {
			if fallbackID > 0 {
				return fmt.Sprintf("%d", fallbackID)
			}
			return ""
		}
		switch val := v.(type) {
		case string:
			return val
		case float64:
			return fmt.Sprintf("%.0f", val)
		default:
			return fmt.Sprintf("%v", val)
		}
	}

	targetZoneStr := fmt.Sprintf("%d", zoneID)
	for _, z := range resp.Data.ZoneInfo {
		zIDStr := parseZoneID(z.ZoneID, z.ID)
		if zoneID == 0 || zIDStr == targetZoneStr {
			for _, ip := range z.PingIPList {
				addSubnet(ip)
			}
		}
		for _, cz := range z.Child {
			czIDStr := parseZoneID(cz.ZoneID, cz.ID)
			if zoneID == 0 || czIDStr == targetZoneStr {
				for _, ip := range cz.PingIPList {
					addSubnet(ip)
				}
			}
		}
	}
}

// GetGameRoutingSubnets queries REST endpoints to dynamically compute CIDR routing subnets for a game and zone
func (c *Client) GetGameRoutingSubnets(gameID, zoneID int) ([]string, error) {
	subnets := make(map[string]bool)

	addSubnet := func(rawIP string) {
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil {
			return
		}
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsPrivate() {
			return
		}
		mask := net.CIDRMask(16, 32)
		network := ip4.Mask(mask)
		subnets[fmt.Sprintf("%s/16", network.String())] = true

		if ip4[0] == 8 && ip4[1] >= 208 && ip4[1] <= 223 {
			subnets["8.216.0.0/16"] = true
			subnets["8.219.0.0/16"] = true
			subnets["8.220.0.0/16"] = true
			subnets["8.221.0.0/16"] = true
			subnets["8.222.0.0/16"] = true
		} else if ip4[0] == 47 && (ip4[1] >= 76 && ip4[1] <= 95 || ip4[1] >= 236 && ip4[1] <= 245) {
			subnets["47.84.0.0/16"] = true
			subnets["47.237.0.0/16"] = true
			subnets["47.238.0.0/16"] = true
			subnets["47.242.0.0/16"] = true
			subnets["47.76.0.0/16"] = true
		}
	}

	// Fetch zone ping IPs and acct_detail_all detection IPs concurrently.
	// Do not mix relay node IPs into game routes unless no game server IPs are reported.
	var (
		wg         sync.WaitGroup
		pingIPs    []string
		acctDetail *model.AcctDetailAllResponse
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		c.extractZonePingIPs(gameID, zoneID, func(ip string) { pingIPs = append(pingIPs, ip) })
	}()
	go func() {
		defer wg.Done()
		acctDetail, _ = c.GetAcctDetailAll(gameID, zoneID)
	}()
	wg.Wait()

	for _, ip := range pingIPs {
		addSubnet(ip)
	}
	if acctDetail != nil {
		for _, pz := range acctDetail.DelayDetectPingZones {
			for _, ip := range pz.DetectionIP {
				addSubnet(ip)
			}
		}
	}
	if len(subnets) == 0 {
		if nodes, err := c.GetGameNodesForZone(gameID, zoneID); err == nil {
			for _, n := range nodes {
				addSubnet(n.NodeIP)
			}
		}
	}

	var result []string
	for s := range subnets {
		result = append(result, s)
	}
	sort.Strings(result)

	return result, nil
}
