package services

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"pentagi/pkg/docker"
	"pentagi/pkg/scope"
	"pentagi/pkg/server/logger"
	"pentagi/pkg/server/models"
	"pentagi/pkg/server/response"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/network"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

const (
	browserNoVNCPortA  = 6080
	browserNoVNCPortB  = 6081
	defaultBrowserNet  = "pentagi-network"
	isolatedBrowserNet = "vulnix-browser-net"
)

type browserStatusPayload struct {
	Profile       string `json:"profile"`
	Running       bool   `json:"running"`
	VNC           bool   `json:"vnc"`
	Chrome        bool   `json:"chrome"`
	CDPReady      bool   `json:"cdp_ready"`
	ContainerName string `json:"container_name"`
	NoVNCPath     string `json:"novnc_path"`
	CDPPort       int    `json:"cdp_port"`
	Error         string `json:"error,omitempty"`
}

type browserStartRequest struct {
	URL string `json:"url"`
}

type browserTypeRequest struct {
	Text string `json:"text"`
}

func normalizeBrowserProfile(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "b", "2":
		return "b"
	default:
		return "a"
	}
}

// BrowserService manages the on-demand Xvfb/noVNC/Chromium Live Browser inside
// a flow's primary worker container and proxies noVNC HTTP + WebSocket traffic.
type BrowserService struct {
	db           *gorm.DB
	dockerClient docker.DockerClient
}

func NewBrowserService(db *gorm.DB, dockerClient docker.DockerClient) *BrowserService {
	return &BrowserService{
		db:           db,
		dockerClient: dockerClient,
	}
}

func (s *BrowserService) resolveAuthorizedContainer(c *gin.Context) (uint64, string, bool) {
	flowID, err := strconv.ParseUint(c.Param("flowID"), 10, 64)
	if err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return 0, "", false
	}

	uid := c.GetUint64("uid")
	privs := c.GetStringSlice("prm")
	var scopeFn func(db *gorm.DB) *gorm.DB
	if slices.Contains(privs, "flows.admin") {
		scopeFn = func(db *gorm.DB) *gorm.DB { return db.Where("id = ?", flowID) }
	} else if slices.Contains(privs, "flows.view") {
		scopeFn = func(db *gorm.DB) *gorm.DB { return db.Where("id = ? AND user_id = ?", flowID, uid) }
	} else {
		response.Error(c, response.ErrNotPermitted, nil)
		return 0, "", false
	}

	var flow models.Flow
	if err = s.db.Model(&flow).Scopes(scopeFn).Take(&flow).Error; err != nil {
		if gorm.IsRecordNotFoundError(err) {
			response.Error(c, response.ErrFlowsNotFound, err)
		} else {
			response.Error(c, response.ErrInternal, err)
		}
		return 0, "", false
	}

	var ctr models.Container
	err = s.db.Where("flow_id = ? AND type = ?", flowID, models.ContainerTypePrimary).
		Order("id DESC").
		Take(&ctr).Error
	if err != nil || strings.TrimSpace(ctr.Name) == "" {
		return flowID, fmt.Sprintf("pentagi-terminal-%d", flowID), true
	}

	return flowID, ctr.Name, true
}

func (s *BrowserService) execBrowserUI(ctx context.Context, containerName string, args ...string) ([]byte, error) {
	cmd := append([]string{"/usr/local/bin/browser-ui"}, args...)
	var env []string
	if pw := strings.TrimSpace(os.Getenv("NOVNC_PASSWORD")); pw != "" {
		env = append(env, "NOVNC_PASSWORD="+pw)
	} else {
		// Worker noVNC is unexposed to host and gated behind Vulnix auth proxy + isolated bridge net.
		env = append(env, "NOVNC_ALLOW_NOPW=1")
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("EXTERNAL_SSL_INSECURE")), "true") {
		env = append(env, "EXTERNAL_SSL_INSECURE=true")
	}
	// Keep Tty: false so closing the exec stream cannot send SIGHUP to detached daemons.
	createResp, err := s.dockerClient.ContainerExecCreate(ctx, containerName, container.ExecOptions{
		Cmd:          cmd,
		Env:          env,
		AttachStdout: true,
		AttachStderr: true,
		Tty:          false,
	})
	if err != nil {
		return nil, err
	}

	attachResp, err := s.dockerClient.ContainerExecAttach(ctx, createResp.ID, container.ExecAttachOptions{Tty: false})
	if err != nil {
		return nil, err
	}
	defer attachResp.Close()

	var stdout, stderr bytes.Buffer
	if _, err := stdcopy.StdCopy(&stdout, &stderr, attachResp.Reader); err != nil {
		return nil, err
	}
	if stdout.Len() > 0 {
		return stdout.Bytes(), nil
	}
	return stderr.Bytes(), nil
}

func parseBrowserStatusJSON(raw []byte, flowID uint64, containerName, profile string) browserStatusPayload {
	profile = normalizeBrowserProfile(profile)
	viewSeg := "view"
	defaultCDP := 9222
	if profile == "b" {
		viewSeg = "view-b"
		defaultCDP = 9223
	}
	payload := browserStatusPayload{
		Profile:       profile,
		ContainerName: containerName,
		NoVNCPath:     fmt.Sprintf("/api/v1/flows/%d/browser/%s/vnc.html?autoconnect=true&resize=scale&compression=2&quality=6&path=api/v1/flows/%d/browser/%s/websockify", flowID, viewSeg, flowID, viewSeg),
		CDPPort:       defaultCDP,
	}

	text := string(raw)
	start := strings.LastIndex(text, "{")
	end := strings.LastIndex(text, "}")
	if start >= 0 && end > start {
		var parsed struct {
			Profile  string `json:"profile"`
			Running  bool   `json:"running"`
			VNC      bool   `json:"vnc"`
			Chrome   bool   `json:"chrome"`
			CDPReady bool   `json:"cdp_ready"`
			CDPPort  int    `json:"cdp_port"`
		}
		if err := json.Unmarshal([]byte(text[start:end+1]), &parsed); err == nil {
			if parsed.Profile != "" {
				payload.Profile = parsed.Profile
			}
			payload.Running = parsed.Running
			payload.VNC = parsed.VNC
			payload.Chrome = parsed.Chrome
			payload.CDPReady = parsed.CDPReady
			if parsed.CDPPort > 0 {
				payload.CDPPort = parsed.CDPPort
			}
		}
	}
	return payload
}

func ensureIsolatedBrowserNetwork(ctx context.Context, cli *client.Client, name string) error {
	if _, err := cli.NetworkInspect(ctx, name, network.InspectOptions{}); err == nil {
		return nil
	}
	_, err := cli.NetworkCreate(ctx, name, network.CreateOptions{
		Driver: "bridge",
	})
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
		return err
	}
	return nil
}

func (s *BrowserService) resolveContainerIP(ctx context.Context, containerName string) (string, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv)
	if err != nil {
		return "", err
	}
	defer cli.Close()
	cli.NegotiateAPIVersion(ctx)

	targetInfo, err := cli.ContainerInspect(ctx, containerName)
	if err != nil {
		return "", fmt.Errorf("worker container %s not running: %w", containerName, err)
	}
	if targetInfo.State == nil || !targetInfo.State.Running {
		return "", fmt.Errorf("worker container %s is not running", containerName)
	}

	allowShared := strings.EqualFold(strings.TrimSpace(os.Getenv("VULNIX_ALLOW_SHARED_BROWSER_NET")), "true")
	joinNet := strings.TrimSpace(os.Getenv("VULNIX_BROWSER_NETWORK"))
	if joinNet == "" {
		joinNet = isolatedBrowserNet
	}

	// Determine networks visible to this Vulnix server container (fallback to known container names).
	selfNetworks := []string{}
	selfID := ""
	candidates := []string{}
	if host, err := os.Hostname(); err == nil && host != "" {
		candidates = append(candidates, host)
	}
	candidates = append(candidates, "vulnix", "pentagi")
	for _, cand := range candidates {
		if selfInfo, err := cli.ContainerInspect(ctx, cand); err == nil {
			selfID = selfInfo.ID
			if selfInfo.NetworkSettings != nil {
				for netName := range selfInfo.NetworkSettings.Networks {
					selfNetworks = append(selfNetworks, netName)
				}
			}
			break
		}
	}

	// Prefer the dedicated isolated browser bridge network so workers cannot reach DB/scraper services.
	if !allowShared {
		if err := ensureIsolatedBrowserNetwork(ctx, cli, joinNet); err != nil {
			return "", fmt.Errorf("failed to ensure isolated browser network %s: %w", joinNet, err)
		}
		if selfID == "" {
			return "", fmt.Errorf("could not resolve server container ID to attach to %s", joinNet)
		}
		if !slices.Contains(selfNetworks, joinNet) {
			if err := cli.NetworkConnect(ctx, joinNet, selfID, &network.EndpointSettings{}); err != nil {
				if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
					return "", fmt.Errorf("failed to attach server to %s: %w", joinNet, err)
				}
			}
		}
		if targetInfo.NetworkSettings != nil {
			if ep, ok := targetInfo.NetworkSettings.Networks[joinNet]; ok && ep != nil && ep.IPAddress != "" {
				return ep.IPAddress, nil
			}
		}
		if err := cli.NetworkConnect(ctx, joinNet, targetInfo.ID, &network.EndpointSettings{}); err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
				return "", fmt.Errorf("failed to attach %s to %s: %w", containerName, joinNet, err)
			}
		}
		updatedInfo, err := cli.ContainerInspect(ctx, targetInfo.ID)
		if err != nil {
			return "", err
		}
		if updatedInfo.NetworkSettings != nil {
			if ep, ok := updatedInfo.NetworkSettings.Networks[joinNet]; ok && ep != nil && ep.IPAddress != "" {
				return ep.IPAddress, nil
			}
		}
		return "", fmt.Errorf("no IP assigned to %s on network %s", containerName, joinNet)
	}

	// Explicit opt-in legacy mode: share PentAGI's primary network.
	if len(selfNetworks) == 0 {
		selfNetworks = []string{defaultBrowserNet}
	}
	if targetInfo.NetworkSettings != nil {
		for _, netName := range selfNetworks {
			if ep, ok := targetInfo.NetworkSettings.Networks[netName]; ok && ep != nil && ep.IPAddress != "" {
				return ep.IPAddress, nil
			}
		}
	}
	legacyNet := selfNetworks[0]
	if err := cli.NetworkConnect(ctx, legacyNet, targetInfo.ID, &network.EndpointSettings{}); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return "", fmt.Errorf("failed to attach %s to %s: %w", containerName, legacyNet, err)
		}
	}
	updatedInfo, err := cli.ContainerInspect(ctx, targetInfo.ID)
	if err != nil {
		return "", err
	}
	if updatedInfo.NetworkSettings != nil {
		if ep, ok := updatedInfo.NetworkSettings.Networks[legacyNet]; ok && ep != nil && ep.IPAddress != "" {
			return ep.IPAddress, nil
		}
	}
	return "", fmt.Errorf("no IP assigned to %s on network %s", containerName, legacyNet)
}

func (s *BrowserService) GetBrowserStatus(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}
	profile := normalizeBrowserProfile(c.Query("profile"))

	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "--profile", profile, "status")
	if err != nil {
		payload := parseBrowserStatusJSON(nil, flowID, containerName, profile)
		payload.Error = "Worker container not running or browser-ui not installed (rebuild vulnix-kali-web:local)"
		response.Success(c, http.StatusOK, payload)
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName, profile))
}

func (s *BrowserService) StartBrowser(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}
	profile := normalizeBrowserProfile(c.Query("profile"))

	var req browserStartRequest
	_ = c.ShouldBindJSON(&req)
	targetURL := strings.TrimSpace(req.URL)
	if targetURL == "" {
		targetURL = "about:blank"
	}
	if targetURL != "about:blank" {
		if err := scope.PolicyFromEnv().CheckTargetWithDNS(c.Request.Context(), targetURL); err != nil {
			response.Error(c, response.ErrNotPermitted, fmt.Errorf("browser target blocked by scope policy: %w", err))
			return
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()

	if _, err := s.resolveContainerIP(ctx, containerName); err != nil {
		logger.FromContext(c).WithError(err).Warn("browser network check failed")
	}

	out, err := s.execBrowserUI(ctx, containerName, "--profile", profile, "start", targetURL)
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to start live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName, profile))
}

func (s *BrowserService) OpenBrowserURL(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}
	profile := normalizeBrowserProfile(c.Query("profile"))

	var req browserStartRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.URL) == "" {
		response.Error(c, response.ErrFlowsInvalidRequest, fmt.Errorf("url is required"))
		return
	}
	targetURL := strings.TrimSpace(req.URL)
	if targetURL != "about:blank" {
		if err := scope.PolicyFromEnv().CheckTargetWithDNS(c.Request.Context(), targetURL); err != nil {
			response.Error(c, response.ErrNotPermitted, fmt.Errorf("browser target blocked by scope policy: %w", err))
			return
		}
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "--profile", profile, "open", targetURL)
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to open URL in live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName, profile))
}

// TypeBrowserText inserts clipboard/pasted text directly into the focused input inside
// the selected Live Browser profile via Playwright CDP (reliable alternative to noVNC clipboard).
func (s *BrowserService) TypeBrowserText(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}
	profile := normalizeBrowserProfile(c.Query("profile"))

	var req browserTypeRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Text == "" {
		response.Error(c, response.ErrFlowsInvalidRequest, fmt.Errorf("text is required"))
		return
	}
	if len(req.Text) > 4096 {
		response.Error(c, response.ErrFlowsInvalidRequest, fmt.Errorf("text too long (max 4096 chars)"))
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "--profile", profile, "type", req.Text)
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to type text in live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName, profile))
}

func (s *BrowserService) StopBrowser(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}
	profile := normalizeBrowserProfile(c.Query("profile"))

	ctx, cancel := context.WithTimeout(c.Request.Context(), 12*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "--profile", profile, "stop")
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to stop live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName, profile))
}

func (s *BrowserService) ProxyBrowserView(c *gin.Context) {
	s.proxyBrowserViewPort(c, browserNoVNCPortA)
}

func (s *BrowserService) ProxyBrowserViewB(c *gin.Context) {
	s.proxyBrowserViewPort(c, browserNoVNCPortB)
}

func (s *BrowserService) proxyBrowserViewPort(c *gin.Context, port int) {
	_, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	workerIP, err := s.resolveContainerIP(ctx, containerName)
	cancel()
	if err != nil {
		c.String(http.StatusBadGateway, "Live browser unavailable: %v", err)
		return
	}

	target, err := url.Parse(fmt.Sprintf("http://%s:%d", workerIP, port))
	if err != nil {
		c.String(http.StatusInternalServerError, "Invalid proxy target")
		return
	}

	proxy := httputil.NewSingleHostReverseProxy(target)
	proxyPath := c.Param("path")
	if proxyPath == "" {
		proxyPath = "/"
	}

	proxy.Director = func(req *http.Request) {
		req.URL.Scheme = target.Scheme
		req.URL.Host = target.Host
		req.URL.Path = proxyPath
		req.URL.RawQuery = c.Request.URL.RawQuery
		req.Host = target.Host
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, "Live browser proxy error: %v", proxyErr)
	}
	proxy.ServeHTTP(c.Writer, c.Request)
}
