import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  FileKey2,
  LayoutDashboard,
  Network,
  Server,
} from 'lucide-react';
import { apiClient, clearAuthToken, getAuthToken } from './api/client';
import { AlertsTab } from './components/AlertsTab';
import { AuthModal, type AuthModalTab } from './components/AuthModal';
import { CertificatesTab } from './components/CertificatesTab';
import { DemoBanner, type SseStatus } from './components/DemoBanner';
import { JobsTelemetryTab } from './components/JobsTelemetryTab';
import { OverviewTab } from './components/OverviewTab';
import { ServicesSchedulesTab } from './components/ServicesSchedulesTab';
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

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<DashboardTab>('overview');
  const [authMe, setAuthMe] = useState<AuthMeResponse | null>(null);
  const [hasToken, setHasToken] = useState<boolean>(() => Boolean(getAuthToken()));

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authModalTab, setAuthModalTab] = useState<AuthModalTab>('login');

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

  const loadAuthMe = useCallback(async () => {
    setHasToken(Boolean(getAuthToken()));
    try {
      const me = await apiClient.getAuthMe();
      setAuthMe(me);
    } catch {
      setAuthMe(null);
    }
  }, []);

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
    await loadAuthMe();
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
    loadAuthMe,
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

  const handleOpenAuth = (initialTab: AuthModalTab = 'login') => {
    setAuthModalTab(initialTab);
    setAuthModalOpen(true);
  };

  const handleSignOut = () => {
    clearAuthToken();
    setHasToken(false);
    void refreshAll();
  };

  const openAlertCount = alerts.filter(
    (a) => a.status.toLowerCase() === 'open',
  ).length;

  const navItems: {
    id: DashboardTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: number;
  }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    {
      id: 'certificates',
      label: 'Certificates',
      icon: FileKey2,
      badge: certificates.length || undefined,
    },
    {
      id: 'services',
      label: 'Services & Schedules',
      icon: Server,
      badge: services.length || undefined,
    },
    {
      id: 'alerts',
      label: 'Alerts & Webhooks',
      icon: Bell,
      badge: openAlertCount || undefined,
    },
    { id: 'trust', label: 'Trust & Blast Radius', icon: Network },
    { id: 'jobs', label: 'Jobs & Telemetry', icon: Activity },
  ];

  const isReadonly = authMe?.is_demo_readonly ?? false;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <DemoBanner
        authMe={authMe}
        sseStatus={sseStatus}
        hasToken={hasToken}
        onOpenAuth={handleOpenAuth}
        onSignOut={handleSignOut}
      />

      {/* Primary Tab Navigation */}
      <nav className="border-b border-slate-800/80 bg-slate-950/70">
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex shrink-0 items-center gap-2 border-b-2 px-3.5 py-3 text-xs font-medium transition ${
                  active
                    ? 'border-cyan-400 text-cyan-300'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                      active
                        ? 'bg-cyan-500/20 text-cyan-200'
                        : 'bg-slate-800 text-slate-400'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6">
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

      <AuthModal
        isOpen={authModalOpen}
        initialTab={authModalTab}
        authMe={authMe}
        onClose={() => setAuthModalOpen(false)}
        onAuthenticated={refreshAll}
      />
    </div>
  );
};

export default App;
