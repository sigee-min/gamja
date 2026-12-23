import { type StatusTone, statusLabel, statusTone } from '@/lib/format';
import { getLocale } from '@/lib/i18n';
import { cn } from '@/lib/utils';

/** One shape per tone, so state never depends on color alone; healthy has the smallest one. */
const MARKS: Record<StatusTone, { className: string; d: string }> = {
  success: { className: 'fill-ok', d: 'M6 2.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7Z' },
  neutral: { className: 'fill-ink3', d: 'M6 1a5 5 0 1 0 0 10A5 5 0 0 0 6 1Zm0 2a3 3 0 1 1 0 6 3 3 0 0 1 0-6Z' },
  idle: { className: 'fill-ink3', d: 'M1 5h10v2H1Z' },
  warn: { className: 'fill-warn', d: 'M6 0.5 12 11.5H0Z' },
  danger: { className: 'fill-bad', d: 'M1 1h10v10H1Z' },
};

const TEXT_CLASSES: Record<StatusTone, string> = {
  success: 'text-ink',
  neutral: 'text-ink',
  idle: 'text-ink3',
  warn: 'font-semibold text-warn',
  danger: 'font-semibold text-bad',
};

/** Korean words for the states `statusLabel` names in English. */
const KO: Record<string, string> = {
  ready: '준비됨',
  online: '준비됨',
  listening: '수신 중',
  unreachable: '연결 안 됨',
  shrunk: '축소됨',
  submitted: '제출됨',
  failed: '실패',
  unknown: '알 수 없음',
  current: '현재',
  historical: '이전',
  active: '사용 중',
  cordoned: '배치 제외',
  maintenance: '점검 중',
  degraded: '성능 저하',
  running: '실행 중',
  draining: '드레인 중',
  fenced: '격리됨',
  growth_detected: '증가 감지',
  pending: '대기 중',
  pending_approval: '승인 대기',
  in_flight: '진행 중',
  executed: '실행됨',
  rolled_back: '되돌림',
  denied_by_policy: '정책에서 거부',
  suppressed_by_maintenance: '점검으로 보류',
  advisory: '참고',
  unavailable: '사용할 수 없음',
  disabled: '꺼짐',
  not_supported: '지원 안 함',
  complete: '완료',
  configured: '설정됨',
  sub_quorum_fail_closed: '정족수 미달로 쓰기 중지',
  pin_warning: '고정 기한 임박',
  pin_expired: '고정 기한 지남',
  brake_active: '제동 중',
  brakes_clear: '제동 없음',
  blocked: '차단됨',
  approved: '승인됨',
  applied: '적용됨',
  rejected: '반려됨',
  verified: '검증됨',
  tampered: '변조됨',
  enabled: '켜짐',
  auto: '자동',
  manual: '수동',
  info: '정보',
  warning: '경고',
  critical: '심각',
  ok: '정상',
  error: '오류',
};

function stateWord(state: string | null | undefined): string {
  return (getLocale() === 'ko' && KO[state || 'unknown']) || statusLabel(state);
}

/** Lifecycle state as a shape and a word, optionally without the shape for inline metadata. */
export function StatusLabel({
  state,
  label,
  textOnly = false,
  className,
}: {
  state: string | null | undefined;
  label?: string;
  textOnly?: boolean;
  className?: string;
}) {
  const tone = statusTone(state);
  const mark = MARKS[tone];
  return (
    <span
      className={cn(
        !textOnly && 'inline-flex items-center gap-2 text-sm whitespace-nowrap',
        TEXT_CLASSES[tone],
        className,
      )}
    >
      {!textOnly && (
        <svg aria-hidden viewBox="0 0 12 12" className={cn('h-2.5 w-2.5 shrink-0', mark.className)}>
          <path fillRule="evenodd" d={mark.d} />
        </svg>
      )}
      {label ?? stateWord(state)}
    </span>
  );
}
