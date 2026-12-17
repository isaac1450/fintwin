"""
FinTwin AI — 규칙 기반 대응 분석 엔진 (FR-15)
GPT API 없이 독립 실행 가능. 향후 AI Provider 연결 인터페이스 포함.
"""
from __future__ import annotations

from typing import List, Optional, Protocol

from .simulation import StrategyResult

RISK_THRESHOLD_DEFAULT = 40.0
MIN_RETENTION_DEFAULT = 60.0


# ------------------------------------------------------------------
# AI 설명 Provider 인터페이스 (향후 연결용 — 현재 미사용)
# ------------------------------------------------------------------

class AIExplanationProvider(Protocol):
    """향후 승인된 데이터 전송 정책이 마련되면 연결할 인터페이스"""

    def explain(self, context: dict) -> str:
        ...


# ------------------------------------------------------------------
# 규칙 기반 대응 분석 엔진
# ------------------------------------------------------------------

class AnalysisEngine:
    """
    규칙 기반 대응 후보 분석.
    - 이 결과를 'GPT 실시간 분석'으로 표시하지 말 것
    - ai_provider는 현재 None (미연결 상태)
    """

    def __init__(
        self,
        risk_threshold: float = RISK_THRESHOLD_DEFAULT,
        min_retention_pct: float = MIN_RETENTION_DEFAULT,
        ai_provider: Optional[AIExplanationProvider] = None,
    ) -> None:
        self._risk_threshold = risk_threshold
        self._min_retention_pct = min_retention_pct
        self._ai_provider = ai_provider  # 현재 미사용

    def analyze(self, strategies: List[StrategyResult]) -> dict:
        """
        전략 비교 분석 및 권장 후보 선정.
        선정 순서:
          1. 긴급 대응 필수 보안 정책 충족 (feasible=True)
          2. 대체 서버 안전성 검증 여부 (경고 없음 우선)
          3. 허용 가능한 잔여 위험 기준 (risk_threshold 이하)
          4. 금융 거래 유지율 (높을수록 우선)
          5. 예상 실패 거래 수 (낮을수록 우선)
        """
        comparison = self._build_comparison(strategies)
        recommended_id, reason = self._select_recommendation(strategies)

        model_limitations = [
            "이 분석은 규칙 기반 휴리스틱 모델이며 실제 보안 전문가 판단을 대체하지 않습니다.",
            "잔여 위험 점수는 실제 침해 확률이나 실측 보안 지표가 아닙니다.",
            "거래 유지율은 단순 용량 계산 기반 추정치이며 실제 운영 환경과 다를 수 있습니다.",
            "트래픽 제한 전략의 효과는 실제 WAF/로드밸런서 설정에 따라 크게 달라집니다.",
            "이 모듈은 GPT API를 사용하지 않으며, AI 생성 분석이 아닙니다.",
        ]

        assumptions = [
            "초기 거래 요청량은 사용자 입력값 기준입니다.",
            "서버 처리 용량은 가상 데이터 기준이며 실제 인프라를 반영하지 않습니다.",
            "대체 서버 전환 시간 비용은 계산에 포함되지 않습니다.",
            "트래픽 제한은 처리 용량 50% 감소로 단순 모델링되었습니다.",
        ]

        return {
            "comparison": comparison,
            "recommended_strategy": recommended_id,
            "recommendation_reason": reason,
            "model_limitations": model_limitations,
            "assumptions": assumptions,
            "simulated": True,
        }

    # ------------------------------------------------------------------
    # 내부 메서드
    # ------------------------------------------------------------------

    def _build_comparison(self, strategies: List[StrategyResult]) -> List[dict]:
        result = []
        for s in strategies:
            pros, cons = self._get_pros_cons(s)
            result.append({
                "strategy_id": s.strategy_id,
                "strategy_name": s.strategy_name,
                "feasible": s.feasible,
                "feasibility_reason": s.feasibility_reason,
                "residual_risk_score": s.residual_risk_score,
                "transaction_retention_pct": s.transaction_retention_pct,
                "expected_success_tpm": s.expected_success_tpm,
                "expected_failure_tpm": s.expected_failure_tpm,
                "affected_service_count": len(s.affected_financial_services),
                "affected_financial_services": s.affected_financial_services,
                "prerequisites": s.prerequisites,
                "warnings": s.warnings,
                "pros": pros,
                "cons": cons,
                "risk_basis": s.residual_risk_basis,
            })
        return result

    def _get_pros_cons(self, s: StrategyResult) -> tuple[List[str], List[str]]:
        pros: List[str] = []
        cons: List[str] = []

        if s.strategy_id == "isolate":
            pros = ["침해 서버를 즉시 차단하여 추가 확산 방지", "보안 정책 준수 확실성 높음"]
            cons = ["해당 서버에 의존하는 금융 업무 중단 가능", "대체 서버 없으면 거래 손실 발생"]
        elif s.strategy_id == "throttle":
            pros = ["서비스 완전 중단 없이 위험 부분 완화", "즉각 적용 가능"]
            cons = ["침해 서버가 계속 운영되어 위험이 완전히 제거되지 않음", "정상 거래도 영향받을 수 있음"]
        elif s.strategy_id == "failover_isolate":
            pros = ["검증된 대체 서버로 서비스 연속성 유지", "침해 서버 완전 격리 가능"]
            cons = ["대체 서버 용량이 부족하면 거래 손실 발생", "전환 시간 동안 순간 서비스 지연 가능"]

        if not s.feasible:
            cons.append(f"실행 불가: {s.feasibility_reason}")
        for w in s.warnings:
            cons.append(f"경고: {w}")

        return pros, cons

    def _select_recommendation(
        self, strategies: List[StrategyResult]
    ) -> tuple[Optional[str], str]:
        # 1단계: 실행 가능한 후보만 선별
        feasible = [s for s in strategies if s.feasible]
        if not feasible:
            return None, "모든 대응 후보가 실행 불가 상태입니다. 담당자 검토가 필요합니다."

        # 2단계: 경고 없는 후보 우선
        no_warning = [s for s in feasible if not s.warnings]
        pool = no_warning if no_warning else feasible

        # 3단계: 위험 기준 충족 (threshold 이하)
        safe = [s for s in pool if s.residual_risk_score <= self._risk_threshold]
        if not safe:
            # 기준 미충족이지만 가장 낮은 위험 선택
            pool.sort(key=lambda s: s.residual_risk_score)
            best = pool[0]
            return best.strategy_id, (
                f"모든 후보가 위험 기준({self._risk_threshold})을 초과합니다. "
                f"가장 낮은 잔여 위험({best.residual_risk_score}) 후보를 조건부 추천합니다. "
                "담당자 최종 검토가 필요합니다."
            )

        # 4단계: 거래 유지율 → 5단계: 실패 거래 수
        safe.sort(key=lambda s: (-s.transaction_retention_pct, s.expected_failure_tpm))
        best = safe[0]

        reason_parts = [f"잔여 위험 점수 {best.residual_risk_score}점(기준 {self._risk_threshold}점 이하 충족)"]
        if not best.warnings:
            reason_parts.append("경고 없음")
        reason_parts.append(f"거래 유지율 {best.transaction_retention_pct}%")
        reason_parts.append(f"예상 실패 거래 {best.expected_failure_tpm} TPM")

        return best.strategy_id, " / ".join(reason_parts)
