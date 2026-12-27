import { Globe, Loader2, Play, RefreshCw, Square } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';
import { Input } from '@/components/ui/input';
import { api, getApiErrorMessage, unwrapApiResponse } from '@/lib/axios';
import { useFlow } from '@/providers/flow-provider';

interface BrowserStatus {
    cdp_port: number;
    cdp_ready: boolean;
    chrome: boolean;
    container_name: string;
    error?: string;
    novnc_path: string;
    running: boolean;
}

function FlowBrowser() {
    const { flowId } = useFlow();
    const [status, setStatus] = useState<BrowserStatus | null>(null);
    const [url, setUrl] = useState('');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [frameKey, setFrameKey] = useState(0);

    const fetchStatus = useCallback(async () => {
        if (!flowId) {
            return;
        }
        try {
            const resp = await api.get<BrowserStatus>(`/flows/${flowId}/browser/status`);
            const data = unwrapApiResponse(resp);
            setStatus(data);
            setError(data.error ?? null);
        } catch (err) {
            setError(getApiErrorMessage(err, 'Failed to check live browser status'));
        }
    }, [flowId]);

    useEffect(() => {
        void fetchStatus();
    }, [fetchStatus]);

    const handleStart = async () => {
        if (!flowId) {
            return;
        }
        setLoading(true);
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/start`, { url: url.trim() || undefined });
            const data = unwrapApiResponse(resp);
            setStatus(data);
            setFrameKey((k) => k + 1);
        } catch (err) {
            setError(getApiErrorMessage(err, 'Failed to start live browser'));
        } finally {
            setLoading(false);
        }
    };

    const handleOpen = async () => {
        if (!flowId || !url.trim()) {
            return;
        }
        setLoading(true);
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/open`, { url: url.trim() });
            const data = unwrapApiResponse(resp);
            setStatus(data);
            setFrameKey((k) => k + 1);
        } catch (err) {
            setError(getApiErrorMessage(err, 'Failed to open URL in live browser'));
        } finally {
            setLoading(false);
        }
    };

    const handleStop = async () => {
        if (!flowId) {
            return;
        }
        setLoading(true);
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/stop`);
            const data = unwrapApiResponse(resp);
            setStatus(data);
        } catch (err) {
            setError(getApiErrorMessage(err, 'Failed to stop live browser'));
        } finally {
            setLoading(false);
        }
    };

    const isRunning = Boolean(status?.running);

    return (
        <div className="flex size-full flex-col gap-2 pr-4">
            <div className="flex flex-wrap items-center gap-2">
                <Badge variant={isRunning ? 'default' : 'secondary'}>
                    {isRunning ? 'Live' : 'Idle (0 MB)'}
                </Badge>

                <Input
                    className="h-8 max-w-md flex-1 text-xs"
                    onChange={(e) => setUrl(e.target.value)}
                    onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                            void (isRunning ? handleOpen() : handleStart());
                        }
                    }}
                    placeholder="https://target.example"
                    value={url}
                />

                {!isRunning ? (
                    <Button
                        disabled={loading || !flowId}
                        onClick={() => void handleStart()}
                        size="sm"
                    >
                        {loading ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Play className="mr-1 size-3.5" />}
                        Start Browser
                    </Button>
                ) : (
                    <>
                        <Button
                            disabled={loading || !url.trim()}
                            onClick={() => void handleOpen()}
                            size="sm"
                            variant="outline"
                        >
                            Go
                        </Button>
                        <Button
                            disabled={loading}
                            onClick={() => setFrameKey((k) => k + 1)}
                            size="sm"
                            title="Reload viewer"
                            variant="outline"
                        >
                            <RefreshCw className="size-3.5" />
                        </Button>
                        <Button
                            disabled={loading}
                            onClick={() => void handleStop()}
                            size="sm"
                            variant="destructive"
                        >
                            {loading ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Square className="mr-1 size-3.5" />}
                            Stop
                        </Button>
                    </>
                )}

                <Button
                    disabled={loading}
                    onClick={() => void fetchStatus()}
                    size="sm"
                    title="Refresh status"
                    variant="ghost"
                >
                    <RefreshCw className="size-3.5" />
                </Button>
            </div>

            {error && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
                    {error}
                </div>
            )}

            {isRunning && status?.novnc_path ? (
                <div className="relative min-h-[360px] flex-1 overflow-hidden rounded-md border bg-black">
                    <iframe
                        className="size-full border-0"
                        key={frameKey}
                        src={status.novnc_path}
                        title="Live Worker Browser"
                    />
                </div>
            ) : (
                <Empty className="flex-1 rounded-md border border-dashed">
                    <EmptyHeader>
                        <EmptyMedia variant="icon">
                            <Globe />
                        </EmptyMedia>
                        <EmptyTitle>On-Demand Live Browser</EmptyTitle>
                        <EmptyDescription>
                            Uses 0 MB RAM/CPU while stopped. Start it to watch or interact with the worker container&apos;s
                            Chromium browser over noVNC — PentAGI&apos;s <code>web-browser</code> Playwright tool attaches
                            automatically via CDP when running.
                        </EmptyDescription>
                    </EmptyHeader>
                    <EmptyContent>
                        <Button
                            disabled={loading || !flowId}
                            onClick={() => void handleStart()}
                            size="sm"
                        >
                            {loading ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Play className="mr-1 size-3.5" />}
                            Start Live Browser
                        </Button>
                    </EmptyContent>
                </Empty>
            )}
        </div>
    );
}

export default FlowBrowser;
