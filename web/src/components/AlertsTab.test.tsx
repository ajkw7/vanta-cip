import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AlertsTab } from './AlertsTab';

describe('AlertsTab', () => {
  it('offers only the webhook severities the API accepts', () => {
    const html = renderToStaticMarkup(
      <AlertsTab
        alerts={[]}
        liveEvents={[]}
        sseStatus="connected"
        webhooks={[]}
        isReadonly={false}
        onRefreshAlerts={() => {}}
        onRefreshWebhooks={() => {}}
      />,
    );
    const values = [...html.matchAll(/<option value="([^"]*)"/g)].map((m) => m[1]);
    expect(values).toEqual(['Info', 'Warning', 'Critical']);
    expect(html).toMatch(/<option value="Warning" selected/);
  });

  it('does not offer to acknowledge resolved alerts', () => {
    const button = (status: string) => {
      const html = renderToStaticMarkup(
        <AlertsTab
          alerts={[
            {
              id: 'x',
              severity: 'Warning',
              source: 'risk',
              subject_label: 'CN=a',
              message: 'm',
              status,
              first_seen_at: '2026-01-01T00:00:00Z',
              last_seen_at: '2026-01-01T00:00:00Z',
            },
          ]}
          liveEvents={[]}
          sseStatus="connected"
          webhooks={[]}
          isReadonly={false}
          onRefreshAlerts={() => {}}
          onRefreshWebhooks={() => {}}
        />,
      );
      return /<button[^>]*shrink-0[^>]*>.*?<\/button>/.exec(html)?.[0];
    };
    expect(button('open')).not.toContain('disabled=""');
    expect(button('open')).toContain('Acknowledge<');
    expect(button('resolved')).toContain('disabled=""');
    expect(button('resolved')).toContain('Resolved<');
  });
});
