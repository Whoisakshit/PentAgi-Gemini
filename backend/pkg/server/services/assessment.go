package services

import (
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"pentagi/pkg/evidence"
	"pentagi/pkg/server/logger"
	"pentagi/pkg/server/models"
	"pentagi/pkg/server/response"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

type flowAssessmentPayload struct {
	Assessment *evidence.FlowAssessment   `json:"assessment"`
	Validation evidence.ValidationSummary `json:"validation"`
	Markdown   string                     `json:"markdown"`
}

type reviewFindingRequest struct {
	Status string `json:"status" binding:"required"`
	Note   string `json:"note"`
}

// AssessmentService serves structured findings, discovered assets, and
// QA validation summaries for authorized flows.
type AssessmentService struct {
	db      *gorm.DB
	dataDir string
}

func NewAssessmentService(db *gorm.DB, dataDir string) *AssessmentService {
	return &AssessmentService{
		db:      db,
		dataDir: dataDir,
	}
}

func (s *AssessmentService) authorizeFlow(c *gin.Context, perm string) (uint64, uint64, bool) {
	flowID, err := strconv.ParseUint(c.Param("flowID"), 10, 64)
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error parsing flow id")
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return 0, 0, false
	}

	uid := c.GetUint64("uid")
	privs := c.GetStringSlice("prm")
	var scope func(db *gorm.DB) *gorm.DB
	if slices.Contains(privs, "flows.admin") {
		scope = func(db *gorm.DB) *gorm.DB {
			return db.Where("id = ?", flowID)
		}
	} else if slices.Contains(privs, perm) {
		scope = func(db *gorm.DB) *gorm.DB {
			return db.Where("id = ? AND user_id = ?", flowID, uid)
		}
	} else {
		response.Error(c, response.ErrNotPermitted, nil)
		return 0, 0, false
	}

	var flow models.Flow
	if err = s.db.Model(&flow).Scopes(scope).Take(&flow).Error; err != nil {
		if gorm.IsRecordNotFoundError(err) {
			response.Error(c, response.ErrFlowsNotFound, err)
		} else {
			response.Error(c, response.ErrInternal, err)
		}
		return 0, 0, false
	}
	return flowID, uid, true
}

func (s *AssessmentService) GetFlowAssessment(c *gin.Context) {
	flowID, _, ok := s.authorizeFlow(c, "flows.view")
	if !ok {
		return
	}

	store := evidence.NewStore(filepath.Join(s.dataDir, "evidence"))
	fa, err := store.Load(int64(flowID))
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error loading flow assessment")
		response.Error(c, response.ErrInternal, err)
		return
	}

	response.Success(c, http.StatusOK, flowAssessmentPayload{
		Assessment: fa,
		Validation: evidence.ValidateFindings(fa.Findings),
		Markdown:   evidence.GenerateMarkdownReport(fa),
	})
}

// ReviewFinding records an authenticated operator's human_reviewed, false_positive,
// or needs_review disposition in the append-only finding history (R7).
func (s *AssessmentService) ReviewFinding(c *gin.Context) {
	flowID, uid, ok := s.authorizeFlow(c, "flows.edit")
	if !ok {
		return
	}

	findingID := strings.TrimSpace(c.Param("findingID"))
	if findingID == "" {
		response.Error(c, response.ErrFlowsInvalidRequest, fmt.Errorf("findingID is required"))
		return
	}

	var req reviewFindingRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}

	status := evidence.ValidationStatus(strings.ToLower(strings.TrimSpace(req.Status)))
	store := evidence.NewStore(filepath.Join(s.dataDir, "evidence"))
	reviewer := fmt.Sprintf("user-%d", uid)
	if err := evidence.HumanReviewFinding(int64(flowID), findingID, status, strings.TrimSpace(req.Note), reviewer, store); err != nil {
		if strings.Contains(err.Error(), "not found") {
			response.Error(c, response.ErrFlowsNotFound, err)
			return
		}
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}

	fa, err := store.Load(int64(flowID))
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error reloading flow assessment")
		response.Error(c, response.ErrInternal, err)
		return
	}

	response.Success(c, http.StatusOK, flowAssessmentPayload{
		Assessment: fa,
		Validation: evidence.ValidateFindings(fa.Findings),
		Markdown:   evidence.GenerateMarkdownReport(fa),
	})
}
