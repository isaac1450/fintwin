import axios from 'axios'
import type {
  CveCardResponse,
  Top10Response,
  MatchResponse,
  NvdLatestResponse,
  TopBadgeResponse,
  SearchResponse,
} from '@/types'

const v1 = axios.create({ baseURL: '/api/v1' })
const api = axios.create({ baseURL: '/api' })

/** FR-03: CVE 한국어 카드 조회 */
export async function getCveCard(cveId: string): Promise<CveCardResponse> {
  const { data } = await v1.get<CveCardResponse>(`/cve/${cveId}/card`)
  return data
}

/** FR-04: 단계 JSON → SVG 생성 */
export async function generateSvg(
  cveId: string,
  stages: CveCardResponse['stages']
): Promise<string> {
  const { data } = await v1.post<{ cve_id: string; svg_base64: string }>(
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
  const { data } = await v1.post<MatchResponse>('/match/cve-inventory', form)
  return data
}

/** FR-06: Top 10 CVE 조회 */
export async function getTop10(limit = 10): Promise<Top10Response> {
  const { data } = await v1.get<Top10Response>('/top10/cve', {
    params: { limit },
  })
  return data
}

/** FR-01: NVD 최신 CVE 목록 */
export async function getNvdLatest(days = 7): Promise<NvdLatestResponse> {
  const { data } = await v1.get<NvdLatestResponse>('/nvd/latest', {
    params: { days },
  })
  return data
}

/** FR-02: 배지 Top CVE */
export async function getTopBadges(limit = 5): Promise<TopBadgeResponse> {
  const { data } = await v1.get<TopBadgeResponse>('/badge/top', {
    params: { limit },
  })
  return data
}

/** FR-07: CVE 검색 */
export async function searchCves(q: string, limit = 20): Promise<SearchResponse> {
  const { data } = await v1.get<SearchResponse>('/search', {
    params: { q, limit },
  })
  return data
}

// ── 팀원 1 직접 API ─────────────────────────────────────────────

export async function listCves(params?: {
  page?: number
  per_page?: number
  kev_only?: boolean
  min_cvss?: number
}): Promise<{ items: any[]; total: number; page: number; per_page: number }> {
  const { data } = await api.get('/cves', { params })
  return data
}

export async function getCveDetail(cveId: string): Promise<any> {
  const { data } = await api.get(`/cves/${cveId}`)
  return data
}

export async function getAffectedServers(cveId: string): Promise<any[]> {
  const { data } = await api.get(`/cves/${cveId}/affected-servers`)
  return data
}

export async function getPriorities(limit = 10): Promise<any[]> {
  const { data } = await api.get('/priorities', { params: { limit } })
  return data
}

export async function listServers(): Promise<any[]> {
  const { data } = await api.get('/servers')
  return data
}

export async function getServerDetail(hostname: string): Promise<any[]> {
  const { data } = await api.get(`/servers/${hostname}`)
  return data
}

export async function getServerCves(hostname: string): Promise<any[]> {
  const { data } = await api.get(`/servers/${hostname}/cves`)
  return data
}

export async function getRecentEvents(limit = 10): Promise<{ events: any[]; simulated: boolean }> {
  const { data } = await api.get('/events/recent', { params: { limit } })
  return data
}

export async function setPatchStatus(
  cveId: string,
  hostname: string,
  status: 'open' | 'patched' | 'wontfix'
): Promise<any> {
  const { data } = await api.post(`/cves/${cveId}/patch-status`, { hostname, status })
  return data
}

export async function getPatchSummary(): Promise<any[]> {
  const { data } = await api.get('/patch/summary')
  return data
}

export async function getPatchStatusForCve(cveId: string): Promise<any[]> {
  const { data } = await api.get(`/patch/status/${cveId}`)
  return data
}

// Twin API
export async function getTwinTopology(): Promise<any> {
  const { data } = await api.get('/twin/topology')
  return data
}

export async function runTwinSimulation(payload: {
  compromised_node_id: string
  severity: string
  transaction_demand_tpm: number
}): Promise<any> {
  const { data } = await api.post('/twin/simulate', payload)
  return data
}
