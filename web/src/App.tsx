import React, { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import {
  apiClient,
  getApiKey,
  getSessionId,
  isSameAccount,
  isStaticDemoMode,
  startNewSession,
  subscribeToSession,
} from './api/client';
import { getDemoAlertStreamEvents } from './api/demoData';
import type { Notice } from './auth/sso';
import { isStepUpPending, subscribeToStepUp } from './auth/stepUp';
import { AlertsTab } from './components/AlertsTab';
import { AuthModal, type AuthModalTab } from './components/AuthModal';
import { CertificatesTab } from './components/CertificatesTab';
import { DemoBanner, type SseStatus } from './components/DemoBanner';
import { JobsTelemetryTab } from './components/JobsTelemetryTab';
import { OverviewTab } from './components/OverviewTab';
import { ServicesSchedulesTab } from './components/ServicesSchedulesTab';
import { StepUpDialog } from './components/StepUpDialog';
import { TrustBlastRadiusTab } from './components/TrustBlastRadiusTab';
import type {
  AlertItem,
  AlertStreamEvent,
  AuthMeResponse,
  Certificate,
  OverviewResponse,
  ScanJob,
  ScanSchedule,
  ServiceEndpoint,
  TrustGraphResponse,
  WebhookConfig,
} from './types';

type DashboardTab =
  | 'overview'
  | 'certificates'
  | 'services'
  | 'alerts'
  | 'trust'
  | 'jobs';

interface DashboardProps {
  activeTab: DashboardTab;
  setActiveTab: (tab: DashboardTab) => void;
  authMe: AuthMeResponse | null;
  onOpenAuth: (initialTab?: AuthModalTab) => void;
  onSignOut: () => void;
}

/** One session's data and alert stream. `App` remounts it for each session. */
const Dashboard: React.FC<DashboardProps> = ({
  activeTab,
  setActiveTab,
  authMe,
  onOpenAuth,
  onSignOut,
}) => {
  // Data states
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewError, setOverviewError] = useState<string | null>(null);

  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [certsLoading, setCertsLoading] = useState(false);

  const [services, setServices] = useState<ServiceEndpoint[]>([]);
  const [schedules, setSchedules] = useState<ScanSchedule[]>([]);

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookConfig[]>([]);
  const [liveEvents, setLiveEvents] = useState<AlertStreamEvent[]>([]);
  const [sseStatus, setSseStatus] = useState<SseStatus>('connecting');

  const [trustGraph, setTrustGraph] = useState<TrustGraphResponse | null>(null);
  const [trustLoading, setTrustLoading] = useState(false);

  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [jobsLoading, setJobsLoading] = useState(false);

  const loadOverview = useCallback(async () => {
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const data = await apiClient.getOverview();
      setOverview(data);
    } catch (err) {
      setOverviewError(err instanceof Error ? err.message : 'Failed to load overview');
    } finally {
      setOverviewLoading(false);
    }
  }, []);

  const loadCertificates = useCallback(async () => {
    setCertsLoading(true);
    try {
      const data = await apiClient.getCertificates();
      setCertificates(data.certificates ?? []);
    } catch {
      // Keep existing state on transient error
    } finally {
      setCertsLoading(false);
    }
  }, []);

  const loadServicesAndSchedules = useCallback(async () => {
    try {
      const [svcResp, schedResp] = await Promise.all([
        apiClient.getServices(),
        apiClient.getSchedules(),
      ]);
      setServices(svcResp.services ?? []);
      setSchedules(schedResp.schedules ?? []);
    } catch {
      // Keep existing state on transient error
    }
  }, []);

  const loadAlerts = useCallback(async () => {
    try {
      const data = await apiClient.getAlerts();
      setAlerts(data.alerts ?? []);
    } catch {
      // Keep existing state
    }
  }, []);

  const loadWebhooks = useCallback(async () => {
    try {
      const data = await apiClient.getWebhooks();
      setWebhooks(data.webhooks ?? []);
    } catch {
      // Webhooks may require operator/admin role
    }
  }, []);

  const loadTrustGraph = useCallback(async () => {
    setTrustLoading(true);
    try {
      const data = await apiClient.getTrustGraph();
      setTrustGraph(data);
    } catch {
      // Keep existing state
    } finally {
      setTrustLoading(false);
    }
  }, []);

  const loadJobs = useCallback(async () => {
    setJobsLoading(true);
    try {
      const data = await apiClient.getScanJobs();
      setJobs(data.jobs ?? []);
    } catch {
      // Keep existing state
    } finally {
      setJobsLoading(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([
      loadOverview(),
      loadCertificates(),
      loadServicesAndSchedules(),
      loadAlerts(),
      loadWebhooks(),
      loadTrustGraph(),
      loadJobs(),
    ]);
  }, [
    loadOverview,
    loadCertificates,
    loadServicesAndSchedules,
    loadAlerts,
    loadWebhooks,
    loadTrustGraph,
    loadJobs,
  ]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Live SSE alerts subscription
  useEffect(() => {
    if (isStaticDemoMode()) {
      setSseStatus('connected');
      setLiveEvents(getDemoAlertStreamEvents());
      return;
    }

    if (typeof EventSource === 'undefined') {
      setSseStatus('disconnected');
      return;
    }

    setSseStatus('connecting');
    const es = new EventSource(apiClient.getAlertsStreamUrl());

    es.onopen = () => {
      setSseStatus('connected');
    };

    es.addEventListener('alert', (event) => {
      try {
        const parsed = JSON.parse((event as MessageEvent).data) as AlertStreamEvent;
        setLiveEvents((prev) => [parsed, ...prev].slice(0, 50));
        void loadAlerts();
        void loadOverview();
      } catch {
        // Ignore malformed SSE payload
      }
    });

    es.onerror = () => {
      setSseStatus('disconnected');
    };

    return () => {
      es.close();
    };
  }, [loadAlerts, loadOverview]);

  const openAlertCount = alerts.filter(
    (a) => a.status.toLowerCase() === 'open',
  ).length;

  const navItems: {
    id: DashboardTab;
    label: string;
    badge?: number;
  }[] = [
    { id: 'overview', label: 'Overview' },
    {
      id: 'certificates',
      label: 'Certificates',
      badge: certificates.length || undefined,
    },
    {
      id: 'services',
      label: 'Services',
      badge: services.length || undefined,
    },
    {
      id: 'alerts',
      label: 'Alerts',
      badge: openAlertCount || undefined,
    },
    { id: 'trust', label: 'Trust' },
    { id: 'jobs', label: 'Jobs' },
  ];

  const isReadonly = authMe?.is_demo_readonly ?? false;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <DemoBanner
        authMe={authMe}
        sseStatus={sseStatus}
        signedIn={Boolean(authMe?.session || getApiKey())}
        onOpenAuth={onOpenAuth}
        onSignOut={onSignOut}
      />

      {/* Primary Tab Navigation */}
      <nav className="border-b border-slate-700">
        <div className="mx-auto flex max-w-6xl gap-6 overflow-x-auto px-4">
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex shrink-0 items-baseline gap-1.5 border-b-2 py-2.5 text-sm ${
                  active
                    ? 'border-slate-100 text-slate-100'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span className="text-xs tabular-nums text-slate-500">{item.badge}</span>
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Main Content */}
      <main className="mx-auto max-w-6xl px-4 py-8">
        {activeTab === 'overview' && (
          <OverviewTab
            overview={overview}
            loading={overviewLoading}
            error={overviewError}
            onRefresh={() => void loadOverview()}
          />
        )}

        {activeTab === 'certificates' && (
          <CertificatesTab
            certificates={certificates}
            loading={certsLoading}
            onRefresh={() => void loadCertificates()}
          />
        )}

        {activeTab === 'services' && (
          <ServicesSchedulesTab
            services={services}
            schedules={schedules}
            isReadonly={isReadonly}
            onRefresh={() => {
              void loadServicesAndSchedules();
              void loadJobs();
            }}
          />
        )}

        {activeTab === 'alerts' && (
          <AlertsTab
            alerts={alerts}
            liveEvents={liveEvents}
            sseStatus={sseStatus}
            webhooks={webhooks}
            isReadonly={isReadonly}
            onRefreshAlerts={() => {
              void loadAlerts();
              void loadOverview();
            }}
            onRefreshWebhooks={() => void loadWebhooks()}
          />
        )}

        {activeTab === 'trust' && (
          <TrustBlastRadiusTab
            trustGraph={trustGraph}
            loading={trustLoading}
            onRefresh={() => void loadTrustGraph()}
          />
        )}

        {activeTab === 'jobs' && (
          <JobsTelemetryTab
            jobs={jobs}
            loading={jobsLoading}
            onRefresh={() => void loadJobs()}
          />
        )}
      </main>
    </div>
  );
};

const NOTICE_COLOR: Record<Notice['kind'], string> = {
  info: 'text-slate-300',
  success: 'text-emerald-300',
  error: 'text-rose-300',
};

interface AppProps {
  /** How the SSO login ended that this page load returned from. */
  ssoResult: Promise<Notice> | null;
}

export const App: React.FC<AppProps> = ({ ssoResult }) => {
  const session = useSyncExternalStore(subscribeToSession, getSessionId, getSessionId);
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [authMe, setAuthMe] = useState<AuthMeResponse | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalTab, setAuthModalTab] = useState<AuthModalTab>('login');
  const stepUpPending = useSyncExternalStore(subscribeToStepUp, isStepUpPending, isStepUpPending);
  const [notice, setNotice] = useState<Notice | null>(
    ssoResult && { kind: 'info', text: 'Finishing SSO...' },
  );

  useEffect(() => {
    void ssoResult?.then(setNotice);
  }, [ssoResult]);

  useEffect(() => {
    let current = true;
    let known: AuthMeResponse | null = null;
    const show = (me: AuthMeResponse | null) => {
      known = me;
      setAuthMe(me);
    };
    show(null);
    const loaded = apiClient.getAuthMe().then(
      (me) => {
        if (current) show(me);
      },
      () => {
        // Stay signed out
      },
    );

    // Other tabs share the cookie, so they may have changed the account.
    const recheck = async () => {
      await loaded;
      const me = await apiClient.recheckAuthMe();
      if (!current || me === undefined) return;
      if (isSameAccount(me, known)) {
        show(me);
      } else {
        startNewSession();
      }
    };
    const onChange = () => void recheck();
    window.addEventListener('focus', onChange);
    const unsubscribe = subscribeToStepUp(onChange);
    return () => {
      current = false;
      window.removeEventListener('focus', onChange);
      unsubscribe();
    };
  }, [session]);

  const handleOpenAuth = (initialTab: AuthModalTab = 'login') => {
    setAuthModalTab(initialTab);
    setAuthModalOpen(true);
  };

  const handleSignOut = async () => {
    try {
      await apiClient.logout();
      setNotice(null);
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'unknown error';
      setNotice({
        kind: 'error',
        text: `Could not sign out, so you may still be signed in: ${reason}`,
      });
    }
  };

  return (
    <>
      {notice && (
        <div
          role="status"
          className={`mx-auto flex max-w-6xl items-baseline justify-between gap-4 px-4 pt-4 text-xs ${NOTICE_COLOR[notice.kind]}`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-slate-400 hover:text-slate-100"
          >
            Dismiss
          </button>
        </div>
      )}
      <Dashboard
        key={session}
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        authMe={authMe}
        onOpenAuth={handleOpenAuth}
        onSignOut={() => void handleSignOut()}
      />
      <AuthModal
        session={session}
        isOpen={authModalOpen}
        initialTab={authModalTab}
        authMe={authMe}
        onClose={() => setAuthModalOpen(false)}
      />
      {stepUpPending && <StepUpDialog authMe={authMe} />}
    </>
  );
};

export default App;
