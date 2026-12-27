package services

import (
	"net/http"
	"path/filepath"
	"slices"
	"strconv"

	"pentagi/pkg/evidence"
	"pentagi/pkg/server/logger"
	"pentagi/pkg/server/models"
	"pentagi/pkg/server/response"

	"github.com/gin-gonic/gin"
	"github.com/jinzhu/gorm"
)

type flowAssessmentPayload struct {
	Assessment *evidence.FlowAssessment  `json:"assessment"`
	Validation evidence.ValidationSummary `json:"validation"`
	Markdown   string                     `json:"markdown"`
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

func (s *AssessmentService) GetFlowAssessment(c *gin.Context) {
	flowID, err := strconv.ParseUint(c.Param("flowID"), 10, 64)
	if err != nil {
		logger.FromContext(c).WithError(err).Errorf("error parsing flow id")
		response.Error(c, response.ErrFlowsInvalidRequest, err)
		return
	}

	uid := c.GetUint64("uid")
	privs := c.GetStringSlice("prm")
	var scope func(db *gorm.DB) *gorm.DB
	if slices.Contains(privs, "flows.admin") {
		scope = func(db *gorm.DB) *gorm.DB {
			return db.Where("id = ?", flowID)
		}
	} else if slices.Contains(privs, "flows.view") {
		scope = func(db *gorm.DB) *gorm.DB {
			return db.Where("id = ? AND user_id = ?", flowID, uid)
		}
	} else {
		response.Error(c, response.ErrNotPermitted, nil)
		return
	}

	var flow models.Flow
	if err = s.db.Model(&flow).Scopes(scope).Take(&flow).Error; err != nil {
		if gorm.IsRecordNotFoundError(err) {
			response.Error(c, response.ErrFlowsNotFound, err)
		} else {
			response.Error(c, response.ErrInternal, err)
		}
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
