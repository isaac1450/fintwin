// FinTwin AI — 서버 상태 색상 및 스타일 상수 (다크 네이비 기반)

import type { NodeStatus } from '../types';

export const NODE_STATUS_COLOR: Record<NodeStatus, string> = {
  normal: '#22c55e',           // 녹색
  suspected: '#ef4444',        // 빨간색
  potentially_affected: '#f97316', // 주황색
  isolated: '#6b7280',         // 회색
  standby: '#3b82f6',          // 파란색
  active_failover: '#60a5fa',  // 밝은 파란색
};

export const NODE_STATUS_LABEL: Record<NodeStatus, string> = {
  normal: '정상',
  suspected: '침해 의심',
  potentially_affected: '잠재 영향',
  isolated: '격리',
  standby: '대기 (대체)',
  active_failover: '전환됨 (대체)',
};

export const CRITICALITY_COLOR: Record<string, string> = {
  critical: '#fbbf24',
  high: '#fb923c',
  medium: '#94a3b8',
  low: '#64748b',
};

// 다크 네이비 테마 토큰
export const THEME = {
  bg: '#0f172a',
  surface: '#1e293b',
  border: '#334155',
  textPrimary: '#f1f5f9',
  textSecondary: '#94a3b8',
  accent: '#3b82f6',
  danger: '#ef4444',
  warning: '#f59e0b',
  success: '#22c55e',
};
