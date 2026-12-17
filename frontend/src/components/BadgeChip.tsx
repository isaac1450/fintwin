/**
 * FR-02: 배지 칩 컴포넌트
 * 팀원 1 UI 연동 준비 — 배지 타입에 따라 색상과 라벨을 표시한다.
 */
import styles from './BadgeChip.module.css'

type BadgeType = 'KEV' | 'HIGH_EPSS' | 'HIGH_CVSS' | 'NORMAL'

const BADGE_CONFIG: Record<BadgeType, { label: string; className: string; title: string }> = {
  KEV:       { label: '실제 악용 확인', className: styles.kev,      title: 'CISA KEV 등재 — 실제 악용 사례 확인됨. 즉시 조치 필요' },
  HIGH_EPSS: { label: '악용 확률 높음', className: styles.highEpss, title: '향후 30일 내 악용 가능성 높음 (EPSS ≥ 50%)' },
  HIGH_CVSS: { label: '심각도 높음',   className: styles.highCvss, title: 'CVSS 9.0 이상 — Critical 등급' },
  NORMAL:    { label: '',              className: '',               title: '' },
}

interface Props {
  badge: BadgeType
}

export default function BadgeChip({ badge }: Props) {
  const config = BADGE_CONFIG[badge]
  if (!config.label) return null
  return (
    <span className={`${styles.chip} ${config.className}`} title={config.title}>
      {config.label}
    </span>
  )
}
