import { AlertTriangle, CheckCircle2, FileSearch, Server, ShieldAlert, Upload } from 'lucide-react';
import { ChangeEvent, useMemo, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type ValidationStatus = 'confirmed' | 'needs_review' | 'unverified' | 'false_positive';

export interface EvidenceItem {
    reference?: string;
    source: string;
    summary: string;
    timestamp: string;
    type: string;
}

export interface Finding {
    affected_target: string;
    created_at: string;
    description: string;
    evidence: EvidenceItem[];
    id: string;
    remediation?: string;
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

export interface FlowAssessment {
    assets: DiscoveredAsset[];
    findings: Finding[];
    flow_id: number;
}

const SAMPLE_ASSESSMENT: FlowAssessment = {
    flow_id: 0,
    assets: [],
    findings: [],
};

const severityBadgeVariant: Record<Severity, 'destructive' | 'default' | 'secondary' | 'outline'> = {
    critical: 'destructive',
    high: 'destructive',
    medium: 'default',
    low: 'secondary',
    info: 'outline',
};

export function DashboardSecOps() {
    const [assessment, setAssessment] = useState<FlowAssessment>(SAMPLE_ASSESSMENT);
    const [severityFilter, setSeverityFilter] = useState<string>('all');
    const [statusFilter, setStatusFilter] = useState<string>('all');
    const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
    const [loadError, setLoadError] = useState<string | null>(null);

    const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;

        try {
            const text = await file.text();
            const parsed = JSON.parse(text) as FlowAssessment;
            setAssessment({
                flow_id: parsed.flow_id ?? 0,
                assets: Array.isArray(parsed.assets) ? parsed.assets : [],
                findings: Array.isArray(parsed.findings) ? parsed.findings : [],
            });
            setSelectedFindingId(parsed.findings?.[0]?.id ?? null);
            setLoadError(null);
        } catch (err) {
            setLoadError(err instanceof Error ? err.message : 'Failed to parse assessment JSON');
        }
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

    const confirmedCount = assessment.findings.filter((f) => f.status === 'confirmed').length;
    const needsReviewCount = assessment.findings.filter((f) => f.status === 'needs_review').length;

    return (
        <div className="flex flex-col gap-6 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                    <h2 className="text-lg font-semibold tracking-tight">SecOps Triage &amp; Evidence Viewer</h2>
                    <p className="text-muted-foreground text-sm">
                        Inspect discovered assets, validated findings, and structured evidence exported from{' '}
                        <code>pkg/evidence</code>.
                    </p>
                </div>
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
                            Load Assessment JSON
                        </span>
                    </Button>
                </label>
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
                                    <option value="confirmed">Confirmed</option>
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
                                No findings loaded. Click &ldquo;Load Assessment JSON&rdquo; to inspect a{' '}
                                <code>flow-&lt;id&gt;.json</code> file.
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
                            Verified artifacts, remediation notes, and target context.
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
                                    </div>
                                </div>
                                <p>{selectedFinding.description}</p>
                                {selectedFinding.remediation && (
                                    <div className="bg-muted/40 rounded-md p-2.5 text-xs">
                                        <span className="font-semibold">Remediation: </span>
                                        {selectedFinding.remediation}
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
                                                </span>
                                                <span className="text-muted-foreground">{ev.timestamp}</span>
                                            </div>
                                            <p className="mt-1">{ev.summary}</p>
                                            {ev.reference && (
                                                <div className="text-muted-foreground mt-1 truncate">
                                                    Ref: {ev.reference}
                                                </div>
                                            )}
                                        </div>
                                    ))}
                                </div>
                            </div>
                        )}
                    </CardContent>
                </Card>
            </div>

            <Card>
                <CardHeader>
                    <CardTitle>Discovered Assets</CardTitle>
                    <CardDescription>Hosts, ports, and services parsed from reconnaissance outputs.</CardDescription>
                </CardHeader>
                <CardContent>
                    {assessment.assets.length === 0 ? (
                        <p className="text-muted-foreground text-sm">No assets loaded yet.</p>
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
