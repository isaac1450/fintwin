import axios from 'axios'
import type {
  CveCardResponse,
  Top10Response,
  MatchResponse,
  NvdLatestResponse,
  TopBadgeResponse,
  SearchResponse,
} from '@/types'

const api = axios.create({ baseURL: '/api/v1' })

/** FR-03: CVE 한국어 카드 조회 */
export async function getCveCard(cveId: string): Promise<CveCardResponse> {
  const { data } = await api.get<CveCardResponse>(`/cve/${cveId}/card`)
  return data
}

/** FR-04: 단계 JSON → SVG 생성 */
export async function generateSvg(
  cveId: string,
  stages: CveCardResponse['stages']
): Promise<string> {
  const { data } = await api.post<{ cve_id: string; svg_base64: string }>(
    `/cve/${cveId}/svg`,
    { stages }
  )
  return data.svg_base64
}

/** FR-05: CSV 인벤토리 매칭 */
export async function matchInventory(
  file: File,
  cveIds?: string[]
): Promise<MatchResponse> {
  const form = new FormData()
  form.append('file', file)
  if (cveIds?.length) form.append('cve_ids', cveIds.join(','))
  const { data } = await api.post<MatchResponse>('/match/cve-inventory', form)
  return data
}

/** FR-06: Top 10 CVE 조회 */
export async function getTop10(limit = 10): Promise<Top10Response> {
  const { data } = await api.get<Top10Response>('/top10/cve', {
    params: { limit },
  })
  return data
}

/** FR-01: NVD 최신 CVE 목록 */
export async function getNvdLatest(days = 7): Promise<NvdLatestResponse> {
  const { data } = await api.get<NvdLatestResponse>('/nvd/latest', {
    params: { days },
  })
  return data
}

/** FR-02: 배지 Top CVE */
export async function getTopBadges(limit = 5): Promise<TopBadgeResponse> {
  const { data } = await api.get<TopBadgeResponse>('/badge/top', {
    params: { limit },
  })
  return data
}

/** FR-07: CVE 검색 */
export async function searchCves(q: string, limit = 20): Promise<SearchResponse> {
  const { data } = await api.get<SearchResponse>('/search', {
    params: { q, limit },
  })
  return data
}
