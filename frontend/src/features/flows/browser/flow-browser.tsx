import { ClipboardPaste, Columns2, Globe, Loader2, Play, RefreshCw, Square } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';

import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty';
import { Input } from '@/components/ui/input';
import { api, getApiErrorMessage, unwrapApiResponse } from '@/lib/axios';
import { useFlow } from '@/providers/flow-provider';

type BrowserProfile = 'a' | 'b';

interface BrowserStatus {
    cdp_port: number;
    cdp_ready: boolean;
    chrome: boolean;
    container_name: string;
    error?: string;
    novnc_path: string;
    profile?: string;
    running: boolean;
}

function FlowBrowser() {
    const { flowId } = useFlow();
    const [activeProfile, setActiveProfile] = useState<BrowserProfile>('a');
    const [splitView, setSplitView] = useState(false);
    const [statuses, setStatuses] = useState<Record<BrowserProfile, BrowserStatus | null>>({ a: null, b: null });
    const [urls, setUrls] = useState<Record<BrowserProfile, string>>({ a: '', b: '' });
    const [pasteText, setPasteText] = useState('');
    const [loading, setLoading] = useState<Record<BrowserProfile, boolean>>({ a: false, b: false });
    const [typing, setTyping] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [frameKeys, setFrameKeys] = useState<Record<BrowserProfile, number>>({ a: 0, b: 0 });

    const fetchStatus = useCallback(
        async (profile: BrowserProfile) => {
            if (!flowId) {
                return;
            }
            try {
                const resp = await api.get<BrowserStatus>(`/flows/${flowId}/browser/status?profile=${profile}`);
                const data = unwrapApiResponse(resp);
                setStatuses((prev) => ({ ...prev, [profile]: data }));
                if (data.error && profile === activeProfile) {
                    setError(data.error);
                }
            } catch (err) {
                if (profile === activeProfile) {
                    setError(getApiErrorMessage(err, 'Failed to check live browser status'));
                }
            }
        },
        [flowId, activeProfile],
    );

    useEffect(() => {
        void fetchStatus('a');
        void fetchStatus('b');
    }, [fetchStatus]);

    const handleStart = async (profile: BrowserProfile) => {
        if (!flowId) {
            return;
        }
        setLoading((prev) => ({ ...prev, [profile]: true }));
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/start?profile=${profile}`, {
                url: urls[profile].trim() || undefined,
            });
            const data = unwrapApiResponse(resp);
            setStatuses((prev) => ({ ...prev, [profile]: data }));
            setFrameKeys((prev) => ({ ...prev, [profile]: prev[profile] + 1 }));
        } catch (err) {
            setError(getApiErrorMessage(err, `Failed to start Browser ${profile.toUpperCase()}`));
        } finally {
            setLoading((prev) => ({ ...prev, [profile]: false }));
        }
    };

    const handleOpen = async (profile: BrowserProfile) => {
        const target = urls[profile].trim();
        if (!flowId || !target) {
            return;
        }
        setLoading((prev) => ({ ...prev, [profile]: true }));
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/open?profile=${profile}`, { url: target });
            const data = unwrapApiResponse(resp);
            setStatuses((prev) => ({ ...prev, [profile]: data }));
            setFrameKeys((prev) => ({ ...prev, [profile]: prev[profile] + 1 }));
        } catch (err) {
            setError(getApiErrorMessage(err, `Failed to open URL in Browser ${profile.toUpperCase()}`));
        } finally {
            setLoading((prev) => ({ ...prev, [profile]: false }));
        }
    };

    const handleStop = async (profile: BrowserProfile) => {
        if (!flowId) {
            return;
        }
        setLoading((prev) => ({ ...prev, [profile]: true }));
        setError(null);
        try {
            const resp = await api.post<BrowserStatus>(`/flows/${flowId}/browser/stop?profile=${profile}`);
            const data = unwrapApiResponse(resp);
            setStatuses((prev) => ({ ...prev, [profile]: data }));
        } catch (err) {
            setError(getApiErrorMessage(err, `Failed to stop Browser ${profile.toUpperCase()}`));
        } finally {
            setLoading((prev) => ({ ...prev, [profile]: false }));
        }
    };

    const handleSendPaste = async () => {
        if (!flowId || !pasteText) {
            return;
        }
        setTyping(true);
        setError(null);
        try {
            await api.post<BrowserStatus>(`/flows/${flowId}/browser/type?profile=${activeProfile}`, {
                text: pasteText,
            });
            setPasteText('');
        } catch (err) {
            setError(getApiErrorMessage(err, `Failed to paste into Browser ${activeProfile.toUpperCase()}`));
        } finally {
            setTyping(false);
        }
    };

    const currentStatus = statuses[activeProfile];
    const currentRunning = Boolean(currentStatus?.running);
    const currentLoading = loading[activeProfile];
    const bothRunning = Boolean(statuses.a?.running) && Boolean(statuses.b?.running);

    const renderPane = (profile: BrowserProfile) => {
        const st = statuses[profile];
        const isRunning = Boolean(st?.running);
        const isBusy = loading[profile];
        const portLabel = profile === 'a' ? '9222' : '9223';

        if (isRunning && st?.novnc_path) {
            return (
                <div className="relative flex min-h-[360px] flex-1 flex-col overflow-hidden rounded-md border bg-black">
                    {splitView && (
                        <div className="flex items-center justify-between border-b bg-muted/40 px-2 py-1 text-[11px]">
                            <span>Account {profile.toUpperCase()} (CDP {portLabel})</span>
                            <Button
                                className="h-5 px-1.5 text-[10px]"
                                onClick={() => setActiveProfile(profile)}
                                size="sm"
                                variant={activeProfile === profile ? 'default' : 'ghost'}
                            >
                                Target Paste
                            </Button>
                        </div>
                    )}
                    <iframe
                        allow="clipboard-read; clipboard-write; fullscreen"
                        className="size-full flex-1 border-0"
                        key={`${profile}-${frameKeys[profile]}`}
                        src={st.novnc_path}
                        title={`Live Worker Browser ${profile.toUpperCase()}`}
                    />
                </div>
            );
        }

        return (
            <Empty className="flex-1 rounded-md border border-dashed">
                <EmptyHeader>
                    <EmptyMedia variant="icon">
                        <Globe />
                    </EmptyMedia>
                    <EmptyTitle>
                        Account {profile.toUpperCase()} Browser (CDP {portLabel})
                    </EmptyTitle>
                    <EmptyDescription>
                        Isolated Chrome profile using 0 MB RAM while stopped. Start Account A and Account B side-by-side
                        for safe IDOR/BOLA testing.
                    </EmptyDescription>
                </EmptyHeader>
                <EmptyContent>
                    <Button
                        disabled={isBusy || !flowId}
                        onClick={() => void handleStart(profile)}
                        size="sm"
                    >
                        {isBusy ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Play className="mr-1 size-3.5" />}
                        Start Browser {profile.toUpperCase()}
                    </Button>
                </EmptyContent>
            </Empty>
        );
    };

    return (
        <div className="flex size-full flex-col gap-2 pr-4">
            <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center rounded-md border p-0.5">
                    <Button
                        className="h-7 px-2.5 text-xs"
                        onClick={() => setActiveProfile('a')}
                        size="sm"
                        variant={activeProfile === 'a' ? 'default' : 'ghost'}
                    >
                        Account A
                        <span className="ml-1.5 opacity-70">{statuses.a?.running ? '●' : '○'}</span>
                    </Button>
                    <Button
                        className="h-7 px-2.5 text-xs"
                        onClick={() => setActiveProfile('b')}
                        size="sm"
                        variant={activeProfile === 'b' ? 'default' : 'ghost'}
                    >
                        Account B
                        <span className="ml-1.5 opacity-70">{statuses.b?.running ? '●' : '○'}</span>
                    </Button>
                </div>

                <Button
                    className="h-8 text-xs"
                    onClick={() => setSplitView((v) => !v)}
                    size="sm"
                    title="Toggle side-by-side Account A & B view"
                    variant={splitView ? 'default' : 'outline'}
                >
                    <Columns2 className="mr-1 size-3.5" />
                    Split
                </Button>

                <Badge variant={currentRunning ? 'default' : 'secondary'}>
                    {currentRunning ? `Live (${activeProfile.toUpperCase()})` : 'Idle (0 MB)'}
                </Badge>

                <Input
                    className="h-8 max-w-sm flex-1 text-xs"
                    onChange={(e) => setUrls((prev) => ({ ...prev, [activeProfile]: e.target.value }))}
                    onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                            void (currentRunning ? handleOpen(activeProfile) : handleStart(activeProfile));
                        }
                    }}
                    placeholder="https://target.example"
                    value={urls[activeProfile]}
                />

                {!currentRunning ? (
                    <Button
                        disabled={currentLoading || !flowId}
                        onClick={() => void handleStart(activeProfile)}
                        size="sm"
                    >
                        {currentLoading ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Play className="mr-1 size-3.5" />}
                        Start
                    </Button>
                ) : (
                    <>
                        <Button
                            disabled={currentLoading || !urls[activeProfile].trim()}
                            onClick={() => void handleOpen(activeProfile)}
                            size="sm"
                            variant="outline"
                        >
                            Go
                        </Button>
                        <Button
                            disabled={currentLoading}
                            onClick={() => setFrameKeys((prev) => ({ ...prev, [activeProfile]: prev[activeProfile] + 1 }))}
                            size="sm"
                            title="Reload viewer"
                            variant="outline"
                        >
                            <RefreshCw className="size-3.5" />
                        </Button>
                        <Button
                            disabled={currentLoading}
                            onClick={() => void handleStop(activeProfile)}
                            size="sm"
                            variant="destructive"
                        >
                            {currentLoading ? <Loader2 className="mr-1 size-3.5 animate-spin" /> : <Square className="mr-1 size-3.5" />}
                            Stop
                        </Button>
                    </>
                )}

                <Button
                    disabled={currentLoading}
                    onClick={() => {
                        void fetchStatus('a');
                        void fetchStatus('b');
                    }}
                    size="sm"
                    title="Refresh status"
                    variant="ghost"
                >
                    <RefreshCw className="size-3.5" />
                </Button>
            </div>

            {currentRunning && (
                <div className="flex items-center gap-2">
                    <Input
                        className="h-7 max-w-md flex-1 text-xs"
                        onChange={(e) => setPasteText(e.target.value)}
                        onKeyDown={(e) => {
                            if (e.key === 'Enter') {
                                void handleSendPaste();
                            }
                        }}
                        placeholder={`Click an input inside Browser ${activeProfile.toUpperCase()}, paste here, press Enter`}
                        value={pasteText}
                    />
                    <Button
                        className="h-7 text-xs"
                        disabled={typing || !pasteText}
                        onClick={() => void handleSendPaste()}
                        size="sm"
                        variant="outline"
                    >
                        {typing ? <Loader2 className="mr-1 size-3 animate-spin" /> : <ClipboardPaste className="mr-1 size-3" />}
                        Paste to {activeProfile.toUpperCase()}
                    </Button>
                </div>
            )}

            {error && (
                <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
                    {error}
                </div>
            )}

            {splitView ? (
                <div className={`grid flex-1 gap-2 ${bothRunning || statuses.a || statuses.b ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1'}`}>
                    {renderPane('a')}
                    {renderPane('b')}
                </div>
            ) : (
                renderPane(activeProfile)
            )}
        </div>
    );
}

export default FlowBrowser;
