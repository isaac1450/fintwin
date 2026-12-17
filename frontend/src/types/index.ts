// ─── CVE 카드 (FR-03) ────────────────────────────────────────
export interface AttackStage {
  step: number
  title: string
  description: string
  is_vulnerable: boolean
}

export interface CveCardResponse {
  cve_id: string
  summary_ko: string
  analogy_ko: string
  stages: AttackStage[]
  cvss: number | null
  epss: number | null
  kev: boolean
  published_date: string | null
  nvd_url: string
  ai_generated: boolean
}

// ─── Top 10 (FR-06) ──────────────────────────────────────────
export interface TopCveItem {
  cve_id: string
  summary_en: string
  summary_ko: string | null
  published_date: string | null
  cvss: number
  epss: number
  kev: boolean
  badge: 'KEV' | 'HIGH_EPSS' | 'HIGH_CVSS' | 'NORMAL'
  sort_reason: string
}

export interface Top10Response {
  top10: TopCveItem[]
  generated_at: string
  cached: boolean
}

// ─── CSV 매칭 (FR-05) ────────────────────────────────────────
export interface MatchedItem {
  cve_id: string
  hostname: string
  role: string
  os: string
  package: string
  installed_version: string
  vulnerable_version: string
  match_reason: string
}

export interface UnmatchedItem {
  cve_id: string
  reason: string
}

export interface MatchResponse {
  matched: MatchedItem[]
  unmatched: UnmatchedItem[]
  total_matched: number
  total_unmatched: number
}

// ─── NVD 수집 (FR-01) ────────────────────────────────────────
export interface NvdCveItem {
  cve_id: string
  summary_en: string
  cvss: number | null
  published_date: string | null
  nvd_url: string
}

export interface NvdLatestResponse {
  cves: NvdCveItem[]
  total: number
  last_fetched_at: string
}

// ─── 배지 (FR-02) ────────────────────────────────────────────
export interface BadgeCveItem {
  cve_id: string
  badge: 'KEV' | 'HIGH_EPSS' | 'HIGH_CVSS' | 'NORMAL'
  cvss: number
  epss: number
  kev: boolean
}

export interface TopBadgeResponse {
  items: BadgeCveItem[]
}

// ─── 검색 (FR-07) ────────────────────────────────────────────
export interface SearchResultItem {
  cve_id: string
  summary_en: string
  cvss: number | null
  published_date: string | null
  nvd_url: string
}

export interface SearchResponse {
  query: string
  results: SearchResultItem[]
  total: number
}
