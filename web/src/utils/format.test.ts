import { describe, expect, it } from 'vitest';
import {
  daysUntil,
  formatDateTime,
  formatInterval,
  formatRelativeTime,
  riskBadgeClasses,
  riskLevel,
  severityBadgeClasses,
  statusBadgeClasses,
  truncateMiddle,
} from './format';

describe('format utilities', () => {
  it('classifies risk scores into expected levels', () => {
    expect(riskLevel(95)).toBe('critical');
    expect(riskLevel(80)).toBe('critical');
    expect(riskLevel(65)).toBe('high');
    expect(riskLevel(40)).toBe('medium');
    expect(riskLevel(10)).toBe('low');
  });

  it('returns distinct badge classes for risk, severity, and status', () => {
    expect(riskBadgeClasses(85)).toContain('rose');
    expect(riskBadgeClasses(15)).toContain('emerald');
    expect(severityBadgeClasses('CRITICAL')).toContain('rose');
    expect(severityBadgeClasses('warning')).toContain('amber');
    expect(statusBadgeClasses('completed')).toContain('emerald');
    expect(statusBadgeClasses('failed')).toContain('rose');
  });

  it('formats ISO timestamps and relative times deterministically', () => {
    expect(formatDateTime(null)).toBe('—');
    expect(formatDateTime('2026-12-18T10:00:00Z')).toBe('2026-12-18 10:00:00 UTC');

    const now = Date.parse('2026-12-18T10:00:00Z');
    expect(formatRelativeTime('2026-12-18T09:59:30Z', now)).toBe('30s ago');
    expect(formatRelativeTime('2026-12-18T10:05:00Z', now)).toBe('in 5m');
    expect(daysUntil('2026-12-28T10:00:00Z', now)).toBe(10);
    // Live alerts carry seconds since 1970.
    expect(formatRelativeTime(now / 1000 - 5, now)).toBe('5s ago');
  });

  it('formats intervals and truncates long strings', () => {
    expect(formatInterval(45)).toBe('45s');
    expect(formatInterval(300)).toBe('5m');
    expect(formatInterval(7200)).toBe('2h');
    expect(formatInterval(86400)).toBe('1d');

    expect(truncateMiddle('short.example.com', 30)).toBe('short.example.com');
    const long = 'CN=very-long-service-certificate.internal.acme.corp';
    const truncated = truncateMiddle(long, 24);
    expect(truncated.length).toBeLessThanOrEqual(24);
    expect(truncated).toContain('...');
  });
});
