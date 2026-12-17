// FinTwin AI — 서버 상세 정보 패널

import React from 'react';
import type { TwinNode, FinancialService } from '../types';
import { NODE_STATUS_COLOR, NODE_STATUS_LABEL, THEME } from '../types/constants';

interface NodeDetailPanelProps {
  node: TwinNode;
  neighbors: { upstream: string[]; downstream: string[] };
  affectedServices: FinancialService[];
  potentialImpact: string[];
  onClose: () => void;
  relatedCveId?: string;
  onViewCve?: (cveId: string) => void;
}

const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <div style={{ marginBottom: 16 }}>
    <div style={{ fontSize: 11, color: THEME.textSecondary, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 6 }}>
      {title}
    </div>
    {children}
  </div>
);

const Tag: React.FC<{ label: string; color?: string }> = ({ label, color = THEME.textSecondary }) => (
  <span style={{
    display: 'inline-block',
    padding: '2px 8px',
    borderRadius: 3,
    border: `1px solid ${color}44`,
    color,
    fontSize: 11,
    marginRight: 4,
    marginBottom: 4,
  }}>
    {label}
  </span>
);

const NodeDetailPanel: React.FC<NodeDetailPanelProps> = ({
  node, neighbors, affectedServices, potentialImpact, onClose, relatedCveId, onViewCve,
}) => {
  const color = NODE_STATUS_COLOR[node.status] ?? '#6b7280';

  return (
    <div style={{
      position: 'absolute',
      right: 16,
      top: 16,
      width: 280,
      background: THEME.surface,
      border: `1px solid ${THEME.border}`,
      borderRadius: 6,
      padding: 16,
      zIndex: 10,
      overflowY: 'auto',
      maxHeight: 'calc(100% - 32px)',
    }}>
      {/* 헤더 */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: 12 }}>
        <div>
          <div style={{ fontSize: 15, fontWeight: 700, color: THEME.textPrimary }}>{node.hostname}</div>
          <div style={{ fontSize: 12, color }}>● {NODE_STATUS_LABEL[node.status]}</div>
        </div>
        <button
          onClick={onClose}
          style={{ background: 'none', border: 'none', color: THEME.textSecondary, cursor: 'pointer', fontSize: 18, lineHeight: 1 }}
        >×</button>
      </div>

      <Section title="서버 역할">
        <div style={{ color: THEME.textPrimary, fontSize: 13 }}>{node.role}</div>
        <div style={{ color: THEME.textSecondary, fontSize: 12, marginTop: 4 }}>
          중요도: <span style={{ color: node.criticality === 'critical' ? THEME.danger : THEME.warning }}>{node.criticality}</span>
        </div>
      </Section>

      <Section title="처리 용량">
        <div style={{ color: THEME.textPrimary, fontSize: 13 }}>
          용량: {node.capacity_tpm.toLocaleString()} TPM<br />
          수요: {node.demand_tpm.toLocaleString()} TPM
        </div>
      </Section>

      <Section title="연결 서버">
        <div style={{ marginBottom: 4 }}>
          <span style={{ fontSize: 11, color: THEME.textSecondary }}>상위 의존 →</span>
          <div>{neighbors.upstream.length ? neighbors.upstream.map(n => <Tag key={n} label={n} />) : <Tag label="없음" />}</div>
        </div>
        <div>
          <span style={{ fontSize: 11, color: THEME.textSecondary }}>하위 의존 →</span>
          <div>{neighbors.downstream.length ? neighbors.downstream.map(n => <Tag key={n} label={n} />) : <Tag label="없음" />}</div>
        </div>
      </Section>

      <Section title="의존 금융 업무">
        {affectedServices.length ? affectedServices.map(s => (
          <Tag key={s.service_id} label={s.name} color={THEME.warning} />
        )) : <Tag label="없음" />}
      </Section>

      <Section title="잠재 영향 범위">
        {potentialImpact.length ? (
          <div style={{ fontSize: 12, color: THEME.warning }}>
            {potentialImpact.map(n => <Tag key={n} label={n} color={THEME.warning} />)}
          </div>
        ) : <Tag label="없음" />}
      </Section>

      <Section title="대체 서버">
        <div style={{ color: THEME.textPrimary, fontSize: 13 }}>
          {node.redundancy_group} 그룹
        </div>
      </Section>

      {relatedCveId && (
        <Section title="관련 CVE">
          <button
            onClick={() => onViewCve?.(relatedCveId)}
            style={{
              background: THEME.accent,
              border: 'none',
              color: '#fff',
              borderRadius: 3,
              padding: '4px 10px',
              fontSize: 12,
              cursor: 'pointer',
            }}
          >
            {relatedCveId} 상세 보기
          </button>
        </Section>
      )}
    </div>
  );
};

export default NodeDetailPanel;
