// FinTwin AI — What-if 대응 후보 비교 카드

import React, { useState } from 'react';
import type { StrategyResult } from '../types';
import { THEME } from '../types/constants';

interface WhatIfComparisonProps {
  strategies: StrategyResult[];
  recommendedId: string | null;
  recommendationReason: string;
  limitations: string[];
  assumptions: string[];
}

const RiskBar: React.FC<{ score: number }> = ({ score }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
    <div style={{ flex: 1, height: 6, background: THEME.border, borderRadius: 3, overflow: 'hidden' }}>
      <div style={{
        width: `${score}%`,
        height: '100%',
        background: score >= 60 ? THEME.danger : score >= 35 ? THEME.warning : THEME.success,
        borderRadius: 3,
      }} />
    </div>
    <span style={{ fontSize: 13, fontWeight: 700, color: THEME.textPrimary, minWidth: 36 }}>{score}</span>
  </div>
);

const StrategyCard: React.FC<{
  strategy: StrategyResult;
  isRecommended: boolean;
}> = ({ strategy: s, isRecommended }) => {
  const [showBasis, setShowBasis] = useState(false);

  return (
    <div style={{
      background: THEME.surface,
      border: `2px solid ${isRecommended ? THEME.accent : s.feasible ? THEME.border : THEME.danger + '66'}`,
      borderRadius: 6,
      padding: 16,
      flex: '1 1 0',
      minWidth: 220,
      position: 'relative',
    }}>
      {isRecommended && (
        <div style={{
          position: 'absolute', top: -12, left: 12,
          background: THEME.accent, color: '#fff',
          fontSize: 11, fontWeight: 700, padding: '2px 8px', borderRadius: 3,
        }}>★ 권장</div>
      )}

      <div style={{ fontSize: 14, fontWeight: 700, color: THEME.textPrimary, marginBottom: 12 }}>
        {s.strategy_name}
      </div>

      {!s.feasible && (
        <div style={{ background: THEME.danger + '22', border: `1px solid ${THEME.danger}`, borderRadius: 3, padding: '4px 8px', fontSize: 12, color: THEME.danger, marginBottom: 8 }}>
          ✗ 실행 불가: {s.feasibility_reason}
        </div>
      )}
      {s.warnings.map((w, i) => (
        <div key={i} style={{ background: THEME.warning + '22', border: `1px solid ${THEME.warning}`, borderRadius: 3, padding: '4px 8px', fontSize: 12, color: THEME.warning, marginBottom: 4 }}>
          ⚠ {w}
        </div>
      ))}

      {/* 핵심 수치 */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 12 }}>
        <div>
          <div style={{ fontSize: 11, color: THEME.textSecondary }}>잔여 위험</div>
          <RiskBar score={s.residual_risk_score} />
        </div>
        <div>
          <div style={{ fontSize: 11, color: THEME.textSecondary }}>거래 유지율</div>
          <div style={{ fontSize: 20, fontWeight: 700, color: s.transaction_retention_pct >= 70 ? THEME.success : THEME.warning }}>
            {s.transaction_retention_pct}%
          </div>
        </div>
        <div>
          <div style={{ fontSize: 11, color: THEME.textSecondary }}>성공 거래</div>
          <div style={{ fontSize: 15, fontWeight: 600, color: THEME.success }}>{s.expected_success_tpm.toLocaleString()} TPM</div>
        </div>
        <div>
          <div style={{ fontSize: 11, color: THEME.textSecondary }}>실패 거래</div>
          <div style={{ fontSize: 15, fontWeight: 600, color: THEME.danger }}>{s.expected_failure_tpm.toLocaleString()} TPM</div>
        </div>
      </div>

      {/* 장단점 */}
      <div style={{ marginBottom: 8 }}>
        {s.pros.map((p, i) => <div key={i} style={{ fontSize: 11, color: THEME.success, marginBottom: 2 }}>✓ {p}</div>)}
        {s.cons.map((c, i) => <div key={i} style={{ fontSize: 11, color: THEME.danger, marginBottom: 2 }}>✗ {c}</div>)}
      </div>

      {/* 전제조건 */}
      {s.prerequisites.length > 0 && (
        <div style={{ marginBottom: 8 }}>
          <div style={{ fontSize: 11, color: THEME.textSecondary, marginBottom: 4 }}>전제조건</div>
          {s.prerequisites.map((p, i) => (
            <div key={i} style={{ fontSize: 11, color: THEME.textSecondary }}>• {p}</div>
          ))}
        </div>
      )}

      {/* 영향 금융 업무 */}
      {s.affected_financial_services.length > 0 && (
        <div style={{ marginBottom: 8 }}>
          <div style={{ fontSize: 11, color: THEME.warning, marginBottom: 4 }}>영향 금융 업무 ({s.affected_financial_services.length}개)</div>
          {s.affected_financial_services.map(svc => (
            <div key={svc.service_id} style={{ fontSize: 11, color: THEME.textSecondary }}>• {svc.name}</div>
          ))}
        </div>
      )}

      {/* 계산 근거 토글 */}
      <button
        onClick={() => setShowBasis(!showBasis)}
        style={{ background: 'none', border: `1px solid ${THEME.border}`, color: THEME.textSecondary, borderRadius: 3, padding: '3px 8px', fontSize: 11, cursor: 'pointer', width: '100%' }}
      >
        {showBasis ? '계산 근거 접기' : '계산 근거 보기'}
      </button>
      {showBasis && (
        <div style={{ marginTop: 8, background: THEME.bg, borderRadius: 3, padding: 8 }}>
          {s.risk_basis.map((b, i) => <div key={i} style={{ fontSize: 11, color: THEME.textSecondary, marginBottom: 2 }}>{b}</div>)}
        </div>
      )}
    </div>
  );
};

const WhatIfComparison: React.FC<WhatIfComparisonProps> = ({
  strategies, recommendedId, recommendationReason, limitations, assumptions,
}) => {
  const [showLimitations, setShowLimitations] = useState(false);

  return (
    <div>
      {/* 권장 이유 */}
      {recommendedId && (
        <div style={{ background: THEME.accent + '22', border: `1px solid ${THEME.accent}`, borderRadius: 4, padding: '8px 12px', marginBottom: 16, fontSize: 13, color: THEME.textPrimary }}>
          <strong>권장 이유:</strong> {recommendationReason}
        </div>
      )}

      {/* 전략 카드 비교 */}
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginBottom: 16 }}>
        {strategies.map(s => (
          <StrategyCard
            key={s.strategy_id}
            strategy={s}
            isRecommended={s.strategy_id === recommendedId}
          />
        ))}
      </div>

      {/* 모델 한계 */}
      <button
        onClick={() => setShowLimitations(!showLimitations)}
        style={{ background: 'none', border: `1px solid ${THEME.border}`, color: THEME.textSecondary, borderRadius: 3, padding: '4px 10px', fontSize: 12, cursor: 'pointer', marginBottom: 8 }}
      >
        {showLimitations ? '모델 한계 및 가정 접기' : '모델 한계 및 가정 보기'}
      </button>
      {showLimitations && (
        <div style={{ background: THEME.surface, border: `1px solid ${THEME.border}`, borderRadius: 4, padding: 12, fontSize: 12 }}>
          <div style={{ color: THEME.warning, fontWeight: 600, marginBottom: 6 }}>모델 한계</div>
          {limitations.map((l, i) => <div key={i} style={{ color: THEME.textSecondary, marginBottom: 3 }}>• {l}</div>)}
          <div style={{ color: THEME.accent, fontWeight: 600, margin: '10px 0 6px' }}>모델 가정</div>
          {assumptions.map((a, i) => <div key={i} style={{ color: THEME.textSecondary, marginBottom: 3 }}>• {a}</div>)}
        </div>
      )}
    </div>
  );
};

export default WhatIfComparison;
