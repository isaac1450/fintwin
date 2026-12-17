// FinTwin AI — 모의 공격 이벤트 타임라인

import React from 'react';
import type { EventRecord } from '../types';
import { THEME } from '../types/constants';

const SEVERITY_COLOR: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#94a3b8',
};

interface EventTimelineProps {
  events: EventRecord[];
}

const EventTimeline: React.FC<EventTimelineProps> = ({ events }) => {
  if (events.length === 0) {
    return (
      <div style={{ color: THEME.textSecondary, fontSize: 13, padding: '8px 0' }}>
        아직 모의 이벤트가 없습니다.
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {[...events].reverse().map((evt) => (
        <div
          key={evt.event_id}
          style={{
            background: THEME.surface,
            border: `1px solid ${SEVERITY_COLOR[evt.severity] ?? THEME.border}44`,
            borderLeft: `3px solid ${SEVERITY_COLOR[evt.severity] ?? THEME.border}`,
            borderRadius: 4,
            padding: '8px 12px',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: SEVERITY_COLOR[evt.severity] ?? THEME.textPrimary }}>
              {evt.cve_id}
            </span>
            <span style={{ fontSize: 11, color: THEME.textSecondary }}>
              {new Date(evt.timestamp).toLocaleTimeString('ko-KR')}
            </span>
          </div>
          <div style={{ fontSize: 12, color: THEME.textPrimary, marginTop: 3 }}>{evt.hostname}</div>
          <div style={{ fontSize: 11, color: THEME.textSecondary, marginTop: 3 }}>{evt.description}</div>
          <div style={{ marginTop: 4 }}>
            <span style={{
              fontSize: 10,
              background: '#1e293b',
              color: '#94a3b8',
              padding: '1px 6px',
              borderRadius: 3,
              border: '1px solid #334155',
            }}>
              [모의 시나리오]
            </span>
          </div>
        </div>
      ))}
    </div>
  );
};

export default EventTimeline;
