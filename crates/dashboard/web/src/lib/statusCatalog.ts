export type StatusTone = 'success' | 'neutral' | 'idle' | 'danger' | 'warn';

interface StatusRow {
  tone: StatusTone;
  en?: string;
  ko?: string;
}

/** Every known state in its exact spelling; a missing word is shown as the literal state. */
const STATUSES: Record<string, StatusRow> = {
  ready: { tone: 'success', en: 'Ready', ko: '준비됨' },
  online: { tone: 'success', en: 'Ready', ko: '준비됨' },
  active: { tone: 'success', en: 'Active', ko: '사용 중' },
  verified: { tone: 'success', en: 'Verified', ko: '검증됨' },
  ok: { tone: 'success', en: 'OK', ko: '정상' },
  executed: { tone: 'success', en: 'Executed', ko: '실행됨' },
  approved: { tone: 'success', en: 'Approved', ko: '승인됨' },
  mounted: { tone: 'success' },
  attached: { tone: 'success' },

  listening: { tone: 'neutral', en: 'Listening', ko: '수신 중' },
  submitted: { tone: 'neutral', en: 'Submitted', ko: '제출됨' },
  current: { tone: 'neutral', en: 'Current', ko: '현재' },
  historical: { tone: 'neutral', en: 'Historical', ko: '이전' },
  running: { tone: 'neutral', en: 'Running', ko: '실행 중' },
  growth_detected: { tone: 'neutral', en: 'Growth detected', ko: '증가 감지' },
  advisory: { tone: 'neutral', en: 'Advisory', ko: '참고' },
  complete: { tone: 'neutral', en: 'Complete', ko: '완료' },
  configured: { tone: 'neutral', en: 'Configured', ko: '설정됨' },
  brakes_clear: { tone: 'neutral', en: 'Brakes clear', ko: '제동 없음' },
  applied: { tone: 'neutral', ko: '적용됨' },
  enabled: { tone: 'neutral', en: 'Enabled', ko: '켜짐' },
  auto: { tone: 'neutral', en: 'Auto', ko: '자동' },
  info: { tone: 'neutral', en: 'Info', ko: '정보' },

  unknown: { tone: 'idle', en: 'Unknown', ko: '알 수 없음' },
  unavailable: { tone: 'idle', en: 'Unavailable', ko: '사용할 수 없음' },
  disabled: { tone: 'idle', en: 'Disabled', ko: '꺼짐' },
  not_supported: { tone: 'idle', en: 'Unsupported', ko: '지원 안 함' },
  manual: { tone: 'idle', en: 'Manual', ko: '수동' },

  cordoned: { tone: 'warn', en: 'Cordoned', ko: '배치 제외' },
  maintenance: { tone: 'warn', en: 'Maintenance', ko: '점검 중' },
  degraded: { tone: 'warn', en: 'Degraded', ko: '성능 저하' },
  draining: { tone: 'warn', en: 'Draining', ko: '드레인 중' },
  pending: { tone: 'warn', en: 'Pending', ko: '대기 중' },
  pending_approval: { tone: 'warn', en: 'Pending approval', ko: '승인 대기' },
  provisioning: { tone: 'warn' },
  in_flight: { tone: 'warn', en: 'In flight', ko: '진행 중' },
  suppressed_by_maintenance: { tone: 'warn', en: 'Suppressed by maintenance', ko: '점검으로 보류' },
  pin_warning: { tone: 'warn', en: 'Pin TTL approaching', ko: '고정 기한 임박' },
  warning: { tone: 'warn', en: 'Warning', ko: '경고' },

  unreachable: { tone: 'danger', en: 'Unreachable', ko: '연결 안 됨' },
  shrunk: { tone: 'danger', en: 'Shrunk', ko: '축소됨' },
  failed: { tone: 'danger', en: 'Failed', ko: '실패' },
  fenced: { tone: 'danger', en: 'Fenced', ko: '격리됨' },
  rolled_back: { tone: 'danger', en: 'Rolled back', ko: '되돌림' },
  denied_by_policy: { tone: 'danger', en: 'Denied by policy', ko: '정책에서 거부' },
  sub_quorum_fail_closed: {
    tone: 'danger',
    en: 'Sub-quorum fail-closed',
    ko: '정족수 미달로 쓰기 중지',
  },
  pin_expired: { tone: 'danger', en: 'Pin TTL exceeded', ko: '고정 기한 지남' },
  brake_active: { tone: 'danger', en: 'Brake active', ko: '제동 중' },
  blocked: { tone: 'danger', en: 'Blocked', ko: '차단됨' },
  rejected: { tone: 'danger', en: 'Rejected', ko: '반려됨' },
  tampered: { tone: 'danger', en: 'Tampered', ko: '변조됨' },
  critical: { tone: 'danger', en: 'Critical', ko: '심각' },
  error: { tone: 'danger', en: 'Error', ko: '오류' },
};

/** Words and tone of a state; own rows only, so any other spelling is literal and neutral. */
export function statusOf(state: string | null | undefined): Required<StatusRow> {
  const key = state || 'unknown';
  const row: StatusRow = Object.hasOwn(STATUSES, key) ? STATUSES[key] : { tone: 'neutral' };
  return { en: key, ko: row.en ?? key, ...row };
}
