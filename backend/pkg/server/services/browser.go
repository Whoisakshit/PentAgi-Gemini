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
	browserNoVNCPort  = 6080
	defaultBrowserNet = "pentagi-network"
)

type browserStatusPayload struct {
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
	var scope func(db *gorm.DB) *gorm.DB
	if slices.Contains(privs, "flows.admin") {
		scope = func(db *gorm.DB) *gorm.DB { return db.Where("id = ?", flowID) }
	} else if slices.Contains(privs, "flows.view") {
		scope = func(db *gorm.DB) *gorm.DB { return db.Where("id = ? AND user_id = ?", flowID, uid) }
	} else {
		response.Error(c, response.ErrNotPermitted, nil)
		return 0, "", false
	}

	var flow models.Flow
	if err = s.db.Model(&flow).Scopes(scope).Take(&flow).Error; err != nil {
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
	// Keep Tty: false so closing the exec stream cannot send SIGHUP to detached daemons.
	createResp, err := s.dockerClient.ContainerExecCreate(ctx, containerName, container.ExecOptions{
		Cmd:          cmd,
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

func parseBrowserStatusJSON(raw []byte, flowID uint64, containerName string) browserStatusPayload {
	payload := browserStatusPayload{
		ContainerName: containerName,
		NoVNCPath:     fmt.Sprintf("/api/v1/flows/%d/browser/view/vnc.html?autoconnect=true&resize=scale&path=api/v1/flows/%d/browser/view/websockify", flowID, flowID),
		CDPPort:       9222,
	}

	text := string(raw)
	start := strings.LastIndex(text, "{")
	end := strings.LastIndex(text, "}")
	if start >= 0 && end > start {
		var parsed struct {
			Running  bool `json:"running"`
			VNC      bool `json:"vnc"`
			Chrome   bool `json:"chrome"`
			CDPReady bool `json:"cdp_ready"`
			CDPPort  int  `json:"cdp_port"`
		}
		if err := json.Unmarshal([]byte(text[start:end+1]), &parsed); err == nil {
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

	// Determine networks visible to this PentAGI server container.
	selfNetworks := []string{defaultBrowserNet}
	if host, err := os.Hostname(); err == nil && host != "" {
		if selfInfo, err := cli.ContainerInspect(ctx, host); err == nil && selfInfo.NetworkSettings != nil {
			selfNetworks = selfNetworks[:0]
			for netName := range selfInfo.NetworkSettings.Networks {
				selfNetworks = append(selfNetworks, netName)
			}
		}
	}

	// Return IP if already sharing a Docker network with PentAGI.
	if targetInfo.NetworkSettings != nil {
		for _, netName := range selfNetworks {
			if ep, ok := targetInfo.NetworkSettings.Networks[netName]; ok && ep != nil && ep.IPAddress != "" {
				return ep.IPAddress, nil
			}
		}
	}

	// Otherwise attach worker container to PentAGI's network so no extra host port is exposed.
	joinNet := defaultBrowserNet
	if len(selfNetworks) > 0 {
		joinNet = selfNetworks[0]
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

func (s *BrowserService) GetBrowserStatus(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 8*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "status")
	if err != nil {
		payload := parseBrowserStatusJSON(nil, flowID, containerName)
		payload.Error = "Worker container not running or browser-ui not installed (rebuild vulnix-kali-web:local)"
		response.Success(c, http.StatusOK, payload)
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName))
}

func (s *BrowserService) StartBrowser(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}

	var req browserStartRequest
	_ = c.ShouldBindJSON(&req)
	targetURL := strings.TrimSpace(req.URL)
	if targetURL == "" {
		targetURL = "about:blank"
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()

	if _, err := s.resolveContainerIP(ctx, containerName); err != nil {
		logger.FromContext(c).WithError(err).Warn("browser network check failed")
	}

	out, err := s.execBrowserUI(ctx, containerName, "start", targetURL)
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to start live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName))
}

func (s *BrowserService) OpenBrowserURL(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}

	var req browserStartRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.URL) == "" {
		response.Error(c, response.ErrFlowsInvalidRequest, fmt.Errorf("url is required"))
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 25*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "open", strings.TrimSpace(req.URL))
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to open URL in live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName))
}

func (s *BrowserService) StopBrowser(c *gin.Context) {
	flowID, containerName, ok := s.resolveAuthorizedContainer(c)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 12*time.Second)
	defer cancel()

	out, err := s.execBrowserUI(ctx, containerName, "stop")
	if err != nil {
		response.Error(c, response.ErrInternal, fmt.Errorf("failed to stop live browser: %w", err))
		return
	}

	response.Success(c, http.StatusOK, parseBrowserStatusJSON(out, flowID, containerName))
}

func (s *BrowserService) ProxyBrowserView(c *gin.Context) {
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

	target, err := url.Parse(fmt.Sprintf("http://%s:%d", workerIP, browserNoVNCPort))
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
