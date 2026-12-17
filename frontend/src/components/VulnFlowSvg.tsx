import { useEffect, useState } from 'react'
import { generateSvg } from '@/api/client'
import type { AttackStage } from '@/types'
import styles from './VulnFlowSvg.module.css'

interface Props {
  cveId: string
  stages: AttackStage[]
}

export default function VulnFlowSvg({ cveId, stages }: Props) {
  const [svgB64, setSvgB64] = useState<string | null>(null)
  const [error, setError] = useState(false)

  useEffect(() => {
    if (!stages.length) return
    generateSvg(cveId, stages)
      .then(setSvgB64)
      .catch(() => setError(true))
  }, [cveId, stages])

  if (error) {
    return (
      <p className={styles.fallback} role="alert">
        SVG 생성에 실패했습니다. 단계 목록을 텍스트로 확인하세요.
      </p>
    )
  }

  if (!svgB64) {
    return <div className={styles.skeleton} aria-busy="true" aria-label="공격 흐름도 로딩 중" />
  }

  return (
    <figure className={styles.figure}>
      <img
        src={`data:image/svg+xml;base64,${svgB64}`}
        alt={`${cveId} 공격 단계 흐름도`}
        className={styles.img}
      />
      <figcaption className={styles.caption}>
        공격 단계 흐름도 — 붉은 단계가 실제 취약 지점입니다.
      </figcaption>
    </figure>
  )
}
