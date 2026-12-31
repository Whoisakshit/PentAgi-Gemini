import { AlertTriangle, CheckCircle2, Download, FileSearch, RefreshCw, Server, ShieldAlert, Upload } from 'lucide-react';
import { ChangeEvent, useCallback, useEffect, useMemo, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { api, getApiErrorMessage, unwrapApiResponse } from '@/lib/axios';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ValidationStatus =
    | 'confirmed'
    | 'detected'
    | 'false_positive'
    | 'human_reviewed'
    | 'impact_verified'
    | 'needs_review'
    | 'reproduced'
    | 'unverified';

export interface EvidenceItem {
    artifact_path?: string;
    baseline?: string;
    negative_control?: string;
    reference?: string;
    request?: string;
    response?: string;
    source: string;
    summary: string;
    timestamp: string;
    type: string;
    verified?: boolean;
}

export interface FindingHistoryEntry {
    new_state: ValidationStatus;
    note: string;
    previous_state?: ValidationStatus;
    source: string;
    timestamp: string;
}

export interface Finding {
    affected_target: string;
    business_impact?: string;
    category?: string;
    confidence?: number;
    created_at: string;
    cvss_score?: number;
    cvss_vector?: string;
    cwe?: string;
    description: string;
    evidence: EvidenceItem[];
    history?: FindingHistoryEntry[];
    id: string;
    remediation?: string;
    reproduction_steps?: string;
    severity: Severity;
    status: ValidationStatus;
    title: string;
}

export interface DiscoveredAsset {
    host: string;
    port?: number;
    protocol?: string;
    service?: string;
    state?: string;
}

export interface Observation {
    kind: string;
    source: string;
    summary: string;
    target: string;
    timestamp: string;
}

export interface ScanRun {
    command: string;
    exit_code: number;
    stage?: string;
    status: string;
    stderr_snippet?: string;
    timestamp: string;
    tool: string;
}

export interface CoverageTracker {
    discovered_endpoints?: string[];
    failed_checks?: string[];
    identities?: string[];
    skipped_checks?: string[];
    target_origin?: string;
    tested_endpoints?: string[];
    tested_vuln_classes?: string[];
}

export interface FlowAssessment {
    assets: DiscoveredAsset[];
    coverage?: CoverageTracker;
    findings: Finding[];
    flow_id: number;
    observations?: Observation[];
    scan_runs?: ScanRun[];
}

interface FlowSummary {
    id: number;
    status?: string;
    title?: string;
}

interface FlowsListResponse {
    flows: FlowSummary[];
    total: number;
}

interface FlowAssessmentResponse {
    assessment: FlowAssessment;
    markdown: string;
}

const EMPTY_ASSESSMENT: FlowAssessment = {
    flow_id: 0,
    assets: [],
    findings: [],
    observations: [],
    scan_runs: [],
};

const normalizeAssessment = (raw: Partial<FlowAssessment> | undefined, fallbackFlowId: number): FlowAssessment => ({
    flow_id: raw?.flow_id ?? fallbackFlowId,
    assets: Array.isArray(raw?.assets) ? raw.assets : [],
    findings: Array.isArray(raw?.findings) ? raw.findings : [],
    observations: Array.isArray(raw?.observations) ? raw.observations : [],
    scan_runs: Array.isArray(raw?.scan_runs) ? raw.scan_runs : [],
    coverage: raw?.coverage,
});

const severityBadgeVariant: Record<Severity, 'destructive' | 'default' | 'secondary' | 'outline'> = {
    critical: 'destructive',
    high: 'destructive',
    medium: 'default',
    low: 'secondary',
    info: 'outline',
};

const isVerifiedStatus = (status: ValidationStatus) =>
    status === 'impact_verified' || status === 'confirmed' || status === 'human_reviewed';

export function DashboardSecOps() {
    const [flows, setFlows] = useState<FlowSummary[]>([]);
    const [selectedFlowId, setSelectedFlowId] = useState<number | null>(null);
    const [assessment, setAssessment] = useState<FlowAssessment>(EMPTY_ASSESSMENT);
    const [markdownReport, setMarkdownReport] = useState<string>('');
    const [severityFilter, setSeverityFilter] = useState<string>('all');
    const [statusFilter, setStatusFilter] = useState<string>('all');
    const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
    const [isLoading, setIsLoading] = useState<boolean>(false);
    const [isReviewing, setIsReviewing] = useState<boolean>(false);
    const [loadError, setLoadError] = useState<string | null>(null);

    const loadFlowAssessment = useCallback(async (flowId: number) => {
        setIsLoading(true);
        try {
            const res = await api.get<FlowAssessmentResponse>(`/flows/${flowId}/assessment/`);
            const data = unwrapApiResponse(res);
            const nextAssessment = normalizeAssessment(data.assessment, flowId);
            setAssessment(nextAssessment);
            setMarkdownReport(data.markdown ?? '');
            setSelectedFindingId((prev) => prev ?? nextAssessment.findings[0]?.id ?? null);
            setLoadError(null);
        } catch (err) {
            setLoadError(getApiErrorMessage(err, 'Failed to load flow assessment'));
        } finally {
            setIsLoading(false);
        }
    }, []);

    const handleReviewFinding = useCallback(
        async (findingId: string, status: 'human_reviewed' | 'false_positive' | 'needs_review') => {
            if (selectedFlowId == null) return;
            setIsReviewing(true);
            try {
                const res = await api.patch<FlowAssessmentResponse>(
                    `/flows/${selectedFlowId}/assessment/findings/${encodeURIComponent(findingId)}/review`,
                    { note: `Updated via SecOps UI to ${status}`, status },
                );
                const data = unwrapApiResponse(res);
                setAssessment(normalizeAssessment(data.assessment, selectedFlowId));
                setMarkdownReport(data.markdown ?? '');
                setLoadError(null);
            } catch (err) {
                setLoadError(getApiErrorMessage(err, 'Failed to update finding review status'));
            } finally {
                setIsReviewing(false);
            }
        },
        [selectedFlowId],
    );

    useEffect(() => {
        let cancelled = false;

        const init = async () => {
            try {
                const res = await api.get<FlowsListResponse>('/flows/?page=1&pageSize=50&type=init');
                const data = unwrapApiResponse(res);
                if (cancelled) return;
                const list = Array.isArray(data.flows) ? data.flows : [];
                setFlows(list);
                if (list.length > 0 && list[0]) {
                    setSelectedFlowId(list[0].id);
                    await loadFlowAssessment(list[0].id);
                }
            } catch (err) {
                if (!cancelled) {
                    setLoadError(getApiErrorMessage(err, 'Unable to load flows list'));
                }
            }
        };

        void init();
        return () => {
            cancelled = true;
        };
    }, [loadFlowAssessment]);

    const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;

        try {
            const text = await file.text();
            const parsed = JSON.parse(text) as Partial<FlowAssessment>;
            const next = normalizeAssessment(parsed, parsed.flow_id ?? 0);
            setAssessment(next);
            setMarkdownReport('');
            setSelectedFindingId(next.findings[0]?.id ?? null);
            setLoadError(null);
        } catch (err) {
            setLoadError(err instanceof Error ? err.message : 'Failed to parse assessment JSON');
        }
    };

    const handleDownloadMarkdown = () => {
        if (!markdownReport) return;
        const blob = new Blob([markdownReport], { type: 'text/markdown;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `vulnix-flow-${assessment.flow_id}-report.md`;
        a.click();
        URL.revokeObjectURL(url);
    };

    const filteredFindings = useMemo(() => {
        return assessment.findings.filter((f) => {
            if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
            if (statusFilter !== 'all' && f.status !== statusFilter) return false;
            return true;
        });
    }, [assessment.findings, severityFilter, statusFilter]);

    const selectedFinding = useMemo(
        () => assessment.findings.find((f) => f.id === selectedFindingId) ?? filteredFindings[0] ?? null,
        [assessment.findings, filteredFindings, selectedFindingId],
    );

    const confirmedCount = assessment.findings.filter((f) => isVerifiedStatus(f.status)).length;
    const needsReviewCount = assessment.findings.filter(
        (f) => f.status === 'needs_review' || f.status === 'detected' || f.status === 'reproduced',
    ).length;
    const unhealthyRuns = (assessment.scan_runs ?? []).filter((r) => r.status !== 'completed' && r.status !== 'ok');

    return (
        <div className="flex flex-col gap-6 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                    <h2 className="text-lg font-semibold tracking-tight">SecOps Triage &amp; Evidence Viewer</h2>
                    <p className="text-muted-foreground text-sm">
                        Live discovered assets, validated findings, and structured evidence from Vulnix flows.
                    </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                    {flows.length > 0 && (
                        <select
                            aria-label="Select assessment flow"
                            className="bg-background rounded-md border px-2.5 py-1.5 text-sm"
                            onChange={(e) => {
                                const id = Number(e.target.value);
                                setSelectedFlowId(id);
                                void loadFlowAssessment(id);
                            }}
                            value={selectedFlowId ?? ''}
                        >
                            {flows.map((flow) => (
                                <option
                                    key={flow.id}
                                    value={flow.id}
                                >
                                    Flow #{flow.id}
                                    {flow.title ? ` — ${flow.title}` : ''}
                                </option>
                            ))}
                        </select>
                    )}

                    {selectedFlowId != null && (
                        <Button
                            disabled={isLoading}
                            onClick={() => void loadFlowAssessment(selectedFlowId)}
                            size="sm"
                            variant="outline"
                        >
                            <RefreshCw className={`mr-2 size-4 ${isLoading ? 'animate-spin' : ''}`} />
                            Refresh
                        </Button>
                    )}

                    {markdownReport && (
                        <Button
                            onClick={handleDownloadMarkdown}
                            size="sm"
                            variant="outline"
                        >
                            <Download className="mr-2 size-4" />
                            Export Report (.md)
                        </Button>
                    )}

                    <label className="inline-flex cursor-pointer items-center gap-2">
                        <input
                            accept="application/json"
                            className="hidden"
                            onChange={handleFileUpload}
                            type="file"
                        />
                        <Button
                            asChild
                            size="sm"
                            variant="outline"
                        >
                            <span>
                                <Upload className="mr-2 size-4" />
                                Import JSON
                            </span>
                        </Button>
                    </label>
                </div>
            </div>

            {loadError && (
                <Card className="border-destructive">
                    <CardContent className="text-destructive pt-4 text-sm">{loadError}</CardContent>
                </Card>
            )}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <Card>
                    <CardHeader className="flex flex-row items-center justify-between pb-2">
                        <CardTitle className="text-sm font-medium">Discovered Assets</CardTitle>
                        <Server className="text-muted-foreground size-4" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold">{assessment.assets.length}</div>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader className="flex flex-row items-center justify-between pb-2">
                        <CardTitle className="text-sm font-medium">Total Findings</CardTitle>
                        <ShieldAlert className="text-muted-foreground size-4" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold">{assessment.findings.length}</div>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader className="flex flex-row items-center justify-between pb-2">
                        <CardTitle className="text-sm font-medium">Confirmed</CardTitle>
                        <CheckCircle2 className="text-muted-foreground size-4" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold">{confirmedCount}</div>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader className="flex flex-row items-center justify-between pb-2">
                        <CardTitle className="text-sm font-medium">Needs Review</CardTitle>
                        <AlertTriangle className="text-muted-foreground size-4" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold">{needsReviewCount}</div>
                    </CardContent>
                </Card>
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader>
                        <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                                <CardTitle>Vulnerability Triage</CardTitle>
                                <CardDescription>Select a finding to inspect supporting evidence.</CardDescription>
                            </div>
                            <div className="flex gap-2">
                                <select
                                    aria-label="Filter by severity"
                                    className="bg-background rounded-md border px-2 py-1 text-xs"
                                    onChange={(e) => setSeverityFilter(e.target.value)}
                                    value={severityFilter}
                                >
                                    <option value="all">All severities</option>
                                    <option value="critical">Critical</option>
                                    <option value="high">High</option>
                                    <option value="medium">Medium</option>
                                    <option value="low">Low</option>
                                    <option value="info">Info</option>
                                </select>
                                <select
                                    aria-label="Filter by status"
                                    className="bg-background rounded-md border px-2 py-1 text-xs"
                                    onChange={(e) => setStatusFilter(e.target.value)}
                                    value={statusFilter}
                                >
                                    <option value="all">All statuses</option>
                                    <option value="human_reviewed">Human Reviewed</option>
                                    <option value="impact_verified">Impact Verified</option>
                                    <option value="confirmed">Confirmed</option>
                                    <option value="reproduced">Reproduced</option>
                                    <option value="detected">Detected</option>
                                    <option value="needs_review">Needs Review</option>
                                    <option value="unverified">Unverified</option>
                                    <option value="false_positive">False Positive</option>
                                </select>
                            </div>
                        </div>
                    </CardHeader>
                    <CardContent>
                        {filteredFindings.length === 0 ? (
                            <p className="text-muted-foreground text-sm">
                                No findings recorded for this flow yet. Run a scan or click &ldquo;Import JSON&rdquo;.
                            </p>
                        ) : (
                            <div className="flex flex-col gap-2">
                                {filteredFindings.map((finding) => (
                                    <button
                                        className={`hover:bg-muted/50 flex items-center justify-between rounded-md border p-3 text-left transition-colors ${
                                            selectedFinding?.id === finding.id ? 'border-primary bg-muted/40' : ''
                                        }`}
                                        key={finding.id}
                                        onClick={() => setSelectedFindingId(finding.id)}
                                        type="button"
                                    >
                                        <div className="min-w-0 pr-2">
                                            <div className="truncate font-medium">{finding.title}</div>
                                            <div className="text-muted-foreground truncate text-xs">
                                                {finding.affected_target}
                                                {finding.cwe ? ` · ${finding.cwe}` : ''}
                                                {finding.cvss_score ? ` · CVSS ${finding.cvss_score.toFixed(1)}` : ''}
                                            </div>
                                        </div>
                                        <div className="flex shrink-0 items-center gap-2">
                                            <Badge variant={severityBadgeVariant[finding.severity]}>
                                                {finding.severity}
                                            </Badge>
                                            <Badge variant="outline">{finding.status}</Badge>
                                        </div>
                                    </button>
                                ))}
                            </div>
                        )}
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle className="flex items-center gap-2">
                            <FileSearch className="size-4" />
                            Evidence Viewer
                        </CardTitle>
                        <CardDescription>
                            Verified artifacts, remediation notes, audit history, and operator review.
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        {!selectedFinding ? (
                            <p className="text-muted-foreground text-sm">Select a finding to view its evidence.</p>
                        ) : (
                            <div className="flex flex-col gap-3 text-sm">
                                <div>
                                    <div className="font-semibold">{selectedFinding.title}</div>
                                    <div className="text-muted-foreground text-xs">
                                        Target: {selectedFinding.affected_target}
                                        {selectedFinding.cwe ? ` · ${selectedFinding.cwe}` : ''}
                                        {selectedFinding.cvss_score
                                            ? ` · CVSS ${selectedFinding.cvss_score.toFixed(1)}`
                                            : ''}
                                        {selectedFinding.confidence
                                            ? ` · Confidence ${Math.round(selectedFinding.confidence * 100)}%`
                                            : ''}
                                    </div>
                                </div>
                                <p>{selectedFinding.description}</p>
                                {selectedFinding.business_impact && (
                                    <div className="bg-muted/30 rounded-md p-2.5 text-xs">
                                        <span className="font-semibold">Business Impact: </span>
                                        {selectedFinding.business_impact}
                                    </div>
                                )}
                                {selectedFinding.reproduction_steps && (
                                    <div className="bg-muted/30 rounded-md p-2.5 text-xs whitespace-pre-wrap">
                                        <span className="font-semibold">Reproduction: </span>
                                        {selectedFinding.reproduction_steps}
                                    </div>
                                )}
                                {selectedFinding.remediation && (
                                    <div className="bg-muted/40 rounded-md p-2.5 text-xs">
                                        <span className="font-semibold">Remediation: </span>
                                        {selectedFinding.remediation}
                                    </div>
                                )}
                                {selectedFlowId != null && (
                                    <div className="flex flex-wrap gap-2">
                                        <Button
                                            disabled={isReviewing}
                                            onClick={() => void handleReviewFinding(selectedFinding.id, 'human_reviewed')}
                                            size="sm"
                                            variant="outline"
                                        >
                                            Approve (Human Reviewed)
                                        </Button>
                                        <Button
                                            disabled={isReviewing}
                                            onClick={() => void handleReviewFinding(selectedFinding.id, 'needs_review')}
                                            size="sm"
                                            variant="outline"
                                        >
                                            Needs Review
                                        </Button>
                                        <Button
                                            disabled={isReviewing}
                                            onClick={() => void handleReviewFinding(selectedFinding.id, 'false_positive')}
                                            size="sm"
                                            variant="outline"
                                        >
                                            False Positive
                                        </Button>
                                    </div>
                                )}
                                <div className="flex flex-col gap-2">
                                    <div className="text-xs font-semibold uppercase tracking-wide">
                                        Evidence ({selectedFinding.evidence?.length ?? 0})
                                    </div>
                                    {(selectedFinding.evidence ?? []).map((ev, idx) => (
                                        <div
                                            className="rounded-md border p-2.5 text-xs"
                                            key={`${ev.source}-${idx}`}
                                        >
                                            <div className="flex items-center justify-between font-medium">
                                                <span>
                                                    {ev.type} &middot; {ev.source}
                                                    {ev.verified ? ' (verified)' : ''}
                                                </span>
                                                <span className="text-muted-foreground">{ev.timestamp}</span>
                                            </div>
                                            <p className="mt-1">{ev.summary}</p>
                                            {ev.baseline && (
                                                <div className="text-muted-foreground mt-1">
                                                    Baseline: {ev.baseline}
                                                </div>
                                            )}
                                            {ev.negative_control && (
                                                <div className="text-muted-foreground mt-1">
                                                    Control: {ev.negative_control}
                                                </div>
                                            )}
                                            {ev.artifact_path && (
                                                <div className="text-muted-foreground mt-1 truncate">
                                                    Artifact: {ev.artifact_path}
                                                </div>
                                            )}
                                            {ev.reference && (
                                                <div className="text-muted-foreground mt-1 truncate">
                                                    Ref: {ev.reference}
                                                </div>
                                            )}
                                        </div>
                                    ))}
                                </div>
                                {(selectedFinding.history?.length ?? 0) > 0 && (
                                    <div className="flex flex-col gap-1">
                                        <div className="text-xs font-semibold uppercase tracking-wide">
                                            Audit History ({selectedFinding.history?.length ?? 0})
                                        </div>
                                        {(selectedFinding.history ?? []).map((entry, idx) => (
                                            <div
                                                className="text-muted-foreground flex justify-between text-[11px]"
                                                key={`${entry.source}-${idx}`}
                                            >
                                                <span>
                                                    {entry.previous_state ? `${entry.previous_state} → ` : ''}
                                                    {entry.new_state} ({entry.source}): {entry.note}
                                                </span>
                                                <span>{entry.timestamp}</span>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>
                        )}
                    </CardContent>
                </Card>
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader>
                        <CardTitle>Scan Health &amp; Coverage</CardTitle>
                        <CardDescription>
                            Tested vulnerability classes plus failed, skipped, or timed-out checks.
                        </CardDescription>
                    </CardHeader>
                    <CardContent className="flex flex-col gap-2 text-xs">
                        <div>
                            <span className="font-semibold">Tested Classes: </span>
                            {(assessment.coverage?.tested_vuln_classes ?? []).join(', ') || 'None recorded yet'}
                        </div>
                        <div>
                            <span className="font-semibold">Unhealthy Scan Runs: </span>
                            {unhealthyRuns.length} / {(assessment.scan_runs ?? []).length}
                        </div>
                        {unhealthyRuns.slice(0, 8).map((run, idx) => (
                            <div
                                className="rounded border p-2"
                                key={`${run.tool}-${idx}`}
                            >
                                <div className="flex justify-between font-medium">
                                    <span>
                                        {run.tool}
                                        {run.stage ? ` (${run.stage})` : ''}
                                    </span>
                                    <Badge variant="outline">
                                        {run.status} (exit {run.exit_code})
                                    </Badge>
                                </div>
                                {run.stderr_snippet && (
                                    <div className="text-muted-foreground mt-1 truncate">{run.stderr_snippet}</div>
                                )}
                            </div>
                        ))}
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader>
                        <CardTitle>Observations ({assessment.observations?.length ?? 0})</CardTitle>
                        <CardDescription>
                            Informational banners, historical URLs, and server hints kept separate from vulnerabilities.
                        </CardDescription>
                    </CardHeader>
                    <CardContent>
                        {(assessment.observations?.length ?? 0) === 0 ? (
                            <p className="text-muted-foreground text-sm">No observations recorded for this flow yet.</p>
                        ) : (
                            <div className="flex flex-col gap-1.5 text-xs">
                                {(assessment.observations ?? []).slice(0, 12).map((obs, idx) => (
                                    <div
                                        className="rounded border p-2"
                                        key={`${obs.source}-${idx}`}
                                    >
                                        <span className="font-medium">[{obs.kind}]</span> {obs.summary}
                                    </div>
                                ))}
                            </div>
                        )}
                    </CardContent>
                </Card>
            </div>

            <Card>
                <CardHeader>
                    <CardTitle>Discovered Assets</CardTitle>
                    <CardDescription>Hosts, ports, and services parsed automatically from recon outputs.</CardDescription>
                </CardHeader>
                <CardContent>
                    {assessment.assets.length === 0 ? (
                        <p className="text-muted-foreground text-sm">No assets recorded for this flow yet.</p>
                    ) : (
                        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                            {assessment.assets.map((asset, idx) => (
                                <div
                                    className="flex items-center justify-between rounded-md border p-2.5 text-xs"
                                    key={`${asset.host}-${asset.port ?? idx}`}
                                >
                                    <div>
                                        <div className="font-medium">{asset.host}</div>
                                        <div className="text-muted-foreground">
                                            {asset.port ? `${asset.port}/${asset.protocol ?? 'tcp'}` : 'host'}{' '}
                                            {asset.service ? `(${asset.service})` : ''}
                                        </div>
                                    </div>
                                    {asset.state && <Badge variant="outline">{asset.state}</Badge>}
                                </div>
                            ))}
                        </div>
                    )}
                </CardContent>
            </Card>
        </div>
    );
}
