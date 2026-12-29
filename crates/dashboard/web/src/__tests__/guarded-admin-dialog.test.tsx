import { createDeferred } from './deferred';
import { act, cleanup, fireEvent, render as renderUi, renderHook, screen, waitFor, within } from '@testing-library/react';
import { DEFAULT_SHIELD_POLICY } from './shieldFixture';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SessionBoundary } from '@/apps/SessionBoundary';
import { type ReadySession, useConsoleSession } from '@/hooks/useConsoleSession';
import { useUserInventory } from '@/hooks/useUserInventory';
import { ShieldSection } from '@/components/admin/ShieldSection';
import {
  SHIELD_LOCAL_ACK_TIMEOUT_MS,
} from '@/components/admin/shield/shieldTypes';
import { DiagnosticsModals, useAdminOverlays } from '@/components/modals/DiagnosticsModals';
import {
  GuardedAdminDialog,
  type GuardedAdminDialogProps,
  type GuardedLocalAcknowledgementProps,
} from '@/components/shared/GuardedAdminDialog';
import { NotificationProvider, useNotifications } from '@/components/shared/notifications';
import { MotionRoot } from '@/components/ui/motion';
import { TooltipProvider } from '@/components/ui/tooltip';
import * as api from '@/lib/api';
import { setLocale } from '@/lib/i18n';
import type {
  AdminOpAction,
  AdminOpExecuteReply,
  AdminOpPreviewReply,
  ConsoleAdminOp,
  ShieldPolicyReply,
} from '@/lib/types';
import { ADMIN_SESSION, FULL_CLUSTER_SNAPSHOT, USER_SESSION } from './fixtures';
import wireContracts from './rust_wire_contracts.json';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSession: vi.fn(),
    getAuthStatus: vi.fn(),
    logout: vi.fn(),
    getCatalog: vi.fn(),
    getUserTables: vi.fn(),
    getShares: vi.fn(),
    getRegistry: vi.fn(),
    getUserVolumes: vi.fn(),
    previewAdminOp: vi.fn(),
    executeAdminOp: vi.fn(),
    getShieldStatus: vi.fn(),
    updateShieldPolicy: vi.fn(),
    restoreShieldWorm: vi.fn(),
    unquarantineShieldPrincipal: vi.fn(),
  };
});

const SERVER_OP: ConsoleAdminOp = {
  action: 'node_drain',
  target_node_id: 'node-7',
  reason: 'operator maintenance',
};

const SERVER_PREVIEW: AdminOpPreviewReply = {
  action: 'node_drain',
  target: 'node-7',
  expected_confirmation: 'node-7',
  impact: { reason: 'operator maintenance' },
  confirmation_token: 'srv-token-abc123',
  confirmation_digest: '0123456789abcdef9876543210fedcba',
  expires_at: 0,
  ttl_seconds: 45,
};

const WORM_LOCK = {
  lock_id: 'worm-lock-42',
  scope: 'bucket:finance',
  snapshot_id: 'pre-attack-42',
  branch_id: null,
  base_generation: 42,
  retain_until_ms: 1_800_000_000_000,
  sealed_at_ms: 1_700_000_000_000,
  reason: 'ransomware suspected',
  principal_id: 'user:mallory',
  sealed_by: 'native-decision-engine',
};
const QUARANTINED = {
  principal_id: 'user:mallory',
  reason: 'high-entropy overwrite burst',
  incident_id: 'inc-rw-1',
  worm_lock_id: 'worm-lock-42',
  quarantined_at_ms: 1_700_000_000_100,
  quarantined_by: 'native-decision-engine',
};

const SERVER_SAYS = {
  en: /^The server checked this action in advance/,
  ko: /^서버가 이 작업을 미리 확인했습니다/,
};
const LOCAL_SAYS = {
  en: /^The server has not checked this in advance/,
  ko: /^서버가 이 작업을 미리 확인하지 않았습니다/,
};

const SERVER_EXEC_REPLY: AdminOpExecuteReply = {
  ok: true,
  audit_seq: 91,
  outcome: 'ok',
  detail: 'Drained node-7',
};

// Compile-time type contract checks: the discriminated union with explicit
// `never` exclusions rejects opposite-branch metadata and removed legacy props
// for fresh object literals, preconstructed prop objects, and JSX spreads.
function _typeContractAssertions() {
  const baseLocal = {
    kind: 'local_acknowledgement' as const,
    open: true,
    onOpenChange: (_open: boolean) => {},
    action: 'RestoreWormSnapshot',
    target: 'worm-lock-42',
    impact: 'Restore snapshot',
    expectedText: 'worm-lock-42',
    localTimeoutMs: SHIELD_LOCAL_ACK_TIMEOUT_MS,
    onAcknowledge: async () => {},
  };

  const baseServer = {
    kind: 'server_confirmation' as const,
    open: true,
    onOpenChange: (_open: boolean) => {},
    op: SERVER_OP,
    preview: SERVER_PREVIEW,
    csrfToken: 'csrf-token',
  };

  const validLocal: GuardedAdminDialogProps = baseLocal;
  const validServer: GuardedAdminDialogProps = baseServer;
  const validLocalSpread = <GuardedAdminDialog {...baseLocal} />;
  const validServerSpread = <GuardedAdminDialog {...baseServer} />;

  // Fresh object literal checks
  const invalidLocalDigest: GuardedAdminDialogProps = {
    ...baseLocal,
    // @ts-expect-error local_acknowledgement cannot carry confirmation_digest
    confirmation_digest: 'fabricated-digest',
  };

  const invalidLocalToken: GuardedAdminDialogProps = {
    ...baseLocal,
    // @ts-expect-error local_acknowledgement cannot carry confirmation_token
    confirmation_token: 'fabricated-token',
  };

  const invalidLocalExpiry: GuardedAdminDialogProps = {
    ...baseLocal,
    // @ts-expect-error local_acknowledgement cannot carry server expires_at
    expires_at: 1_900_000_000,
  };

  const invalidLocalTtl: GuardedAdminDialogProps = {
    ...baseLocal,
    // @ts-expect-error local_acknowledgement cannot carry server ttl_seconds
    ttl_seconds: 60,
  };

  // @ts-expect-error local_acknowledgement cannot carry AdminOpPreviewReply
  const invalidLocalPreview: GuardedAdminDialogProps = {
    ...baseLocal,
    preview: SERVER_PREVIEW,
  };

  const invalidRemovedOverride: GuardedAdminDialogProps = {
    ...baseServer,
    // @ts-expect-error onConfirmOverride was removed from GuardedAdminDialogProps
    onConfirmOverride: async () => {},
  };

  // @ts-expect-error server_confirmation cannot carry localTimeoutMs
  const invalidServerLocalTimeout: GuardedAdminDialogProps = {
    ...baseServer,
    localTimeoutMs: 60_000,
  };

  // Preconstructed object & JSX spread checks (bypass excess-property checking)
  const preconstructedLocalPreview = { ...baseLocal, preview: SERVER_PREVIEW };
  // @ts-expect-error preconstructed local props cannot carry server preview
  const invalidPreconstructedLocalPreview: GuardedAdminDialogProps = preconstructedLocalPreview;
  // @ts-expect-error JSX spread local props cannot carry server preview
  const invalidSpreadLocalPreview = <GuardedAdminDialog {...preconstructedLocalPreview} />;

  const preconstructedLocalDigest = { ...baseLocal, confirmation_digest: 'fabricated-digest' };
  // @ts-expect-error preconstructed local props cannot carry confirmation_digest
  const invalidPreconstructedLocalDigest: GuardedAdminDialogProps = preconstructedLocalDigest;
  // @ts-expect-error JSX spread local props cannot carry confirmation_digest
  const invalidSpreadLocalDigest = <GuardedAdminDialog {...preconstructedLocalDigest} />;

  const preconstructedLocalToken = { ...baseLocal, confirmation_token: 'fabricated-token' };
  // @ts-expect-error preconstructed local props cannot carry confirmation_token
  const invalidPreconstructedLocalToken: GuardedAdminDialogProps = preconstructedLocalToken;
  // @ts-expect-error JSX spread local props cannot carry confirmation_token
  const invalidSpreadLocalToken = <GuardedAdminDialog {...preconstructedLocalToken} />;

  const preconstructedLocalExpiry = { ...baseLocal, expires_at: 1_900_000_000 };
  // @ts-expect-error preconstructed local props cannot carry expires_at
  const invalidPreconstructedLocalExpiry: GuardedAdminDialogProps = preconstructedLocalExpiry;
  // @ts-expect-error JSX spread local props cannot carry expires_at
  const invalidSpreadLocalExpiry = <GuardedAdminDialog {...preconstructedLocalExpiry} />;

  const preconstructedLocalTtl = { ...baseLocal, ttl_seconds: 60 };
  // @ts-expect-error preconstructed local props cannot carry ttl_seconds
  const invalidPreconstructedLocalTtl: GuardedAdminDialogProps = preconstructedLocalTtl;
  // @ts-expect-error JSX spread local props cannot carry ttl_seconds
  const invalidSpreadLocalTtl = <GuardedAdminDialog {...preconstructedLocalTtl} />;

  const preconstructedLocalOverride = { ...baseLocal, onConfirmOverride: async () => {} };
  // @ts-expect-error preconstructed local props cannot carry removed onConfirmOverride
  const invalidPreconstructedLocalOverride: GuardedAdminDialogProps = preconstructedLocalOverride;
  // @ts-expect-error JSX spread local props cannot carry removed onConfirmOverride
  const invalidSpreadLocalOverride = <GuardedAdminDialog {...preconstructedLocalOverride} />;

  const preconstructedServerOverride = { ...baseServer, onConfirmOverride: async () => {} };
  // @ts-expect-error preconstructed server props cannot carry removed onConfirmOverride
  const invalidPreconstructedServerOverride: GuardedAdminDialogProps = preconstructedServerOverride;
  // @ts-expect-error JSX spread server props cannot carry removed onConfirmOverride
  const invalidSpreadServerOverride = <GuardedAdminDialog {...preconstructedServerOverride} />;

  const preconstructedServerLocalTimeout = { ...baseServer, localTimeoutMs: 60_000 };
  // @ts-expect-error preconstructed server props cannot carry localTimeoutMs
  const invalidPreconstructedServerLocalTimeout: GuardedAdminDialogProps =
    preconstructedServerLocalTimeout;
  const invalidSpreadServerLocalTimeout = (
    // @ts-expect-error JSX spread server props cannot carry localTimeoutMs
    <GuardedAdminDialog {...preconstructedServerLocalTimeout} />
  );

  return [
    validLocal,
    validServer,
    validLocalSpread,
    validServerSpread,
    invalidLocalDigest,
    invalidLocalToken,
    invalidLocalExpiry,
    invalidLocalTtl,
    invalidLocalPreview,
    invalidRemovedOverride,
    invalidServerLocalTimeout,
    invalidPreconstructedLocalPreview,
    invalidSpreadLocalPreview,
    invalidPreconstructedLocalDigest,
    invalidSpreadLocalDigest,
    invalidPreconstructedLocalToken,
    invalidSpreadLocalToken,
    invalidPreconstructedLocalExpiry,
    invalidSpreadLocalExpiry,
    invalidPreconstructedLocalTtl,
    invalidSpreadLocalTtl,
    invalidPreconstructedLocalOverride,
    invalidSpreadLocalOverride,
    invalidPreconstructedServerOverride,
    invalidSpreadServerOverride,
    invalidPreconstructedServerLocalTimeout,
    invalidSpreadServerLocalTimeout,
  ];
}
void _typeContractAssertions;

/** For each preview of the Rust fixture: the consequence, and a detail row, in English and in Korean. */
const SAID: [AdminOpAction, en: RegExp, ko: RegExp, enRow?: string, koRow?: string][] = [
  ['join_token_issue', /^Anyone .* role agent, until the token expires/, /^새 토큰을 가진 사람은 누구나 .* agent 역할로/, 'Uses1', '사용 횟수1'],
  ['join_token_issue', /^Anyone .* as node node-9 in the role controller/, /^새 토큰을 가진 사람은 누구나 .* node-9 노드로, controller 역할로/, 'Valid for90 min', '유효 시간90분'],
  ['join_token_revoke', /cannot be undone.*already joined stay/, /되돌릴 수 없습니다.*그대로 남습니다/],
  ['node_cordon', /^No new data .* still answers requests/, /새 데이터를 배치하지 않습니다.*요청도 계속 처리합니다/, 'Reason디스크 교체 <b>#12</b> {target}', '사유디스크 교체 <b>#12</b> {target}'],
  ['node_uncordon', /^New data can be placed on node-2 again/, /^node-2 노드에 다시 새 데이터를 배치하고/],
  ['node_drain', /^Replica groups that node-2 leads are unavailable.*is not moved.*safe to remove/, /^node-2 노드가 리더인 .* 사용할 수 없습니다.*옮기지 않으므로.*아닙니다/],
  ['node_maintenance', /out of service.*unavailable until.*fewer failures.*503/, /서비스에서 제외합니다.*사용할 수 없습니다.*장애가 줄어듭니다.*503/, 'Reasonnew power supply', '사유new power supply'],
  ['repl_step_down', /^node-2 is cut off .* refuses writes until/, /^node-2 노드가 격리되어 .* 쓰기를 거부합니다/, 'Only in term9,007,199,254,740,993', '실행 조건: 현재 텀9,007,199,254,740,993'],
  ['repl_promote', /Request an election on node-3 after it has applied order 18,446,744,073,709,551,615\./, /node-3 노드가 순서 18,446,744,073,709,551,615까지 적용한 후/, `Group${'01'.repeat(16)}`, `그룹${'01'.repeat(16)}`],
  ['repl_promote', /Request an election on node-3 after it has applied order 0\./, /node-3 노드가 순서 0까지 적용한 후/, 'Voting membersnode-3\nnode-4', '투표 구성원node-3\nnode-4'],
  ['repl_reconcile', /^node-2 checks .* rebuilds shards/, /^node-2 노드가 .* 샤드를 다시 만듭니다/],
  ['gc_trigger', /nothing uses any more is deleted for good/, /더 이상 쓰이지 않는 데이터를 영구 삭제/, 'Time limit10 min', '제한 시간10분'],
  ['gc_trigger', /^Test run: nothing is deleted/, /^시험 실행이므로 아무것도 삭제하지 않습니다/, 'Time limit5 s', '제한 시간5초'],
  ['seal_segment', /^node-2 permanently closes the data segment that is active when this action runs\. .*different one than now.*compacts closed segments.*less than half/, /실행되는 시점에 node-2 노드에서 활성 상태인 .*지금과 다른 세그먼트일 수 있습니다.*절반이 안 되는/],
  ['seal_segment', /^Test run: no segment is closed and nothing is compacted\. node-2 only reports/, /^시험 실행이므로 세그먼트를 닫거나 정리하지 않습니다\. node-2 노드가/],
  ['device_op', /^node-2 uses all the space of device 1\./, /장치 1의 전체 공간을 사용합니다/],
  ['device_op', /^Device 1 of node-2 grows to 9,007,199,254,740,993 bytes/, /장치 1 크기를 9,007,199,254,740,993바이트로 늘립니다/],
  ['device_op', /spare device 0, which must be blank/, /예비 장치 0에 .* 비어 있어야 합니다/],
  ['device_op', /creates spare device 2 with 4,000,787,030,016 bytes/, /4,000,787,030,016바이트 크기의 예비 장치\(번호 2\)/],
  ['device_op', /^node-2 stops serving .* device 0 is copied to spare device 1\..*restart it/, /읽기와 쓰기를 멈춥니다.*장치 0의 .* 예비 장치 1에 복사합니다/],
  ['device_op', /^node-2 stops serving .* device 4294967295 .* removed/, /멈춥니다.*장치 4294967295의 .* 제거합니다/],
  ['device_op', /^node-2 stops serving .* device 3 .* removed/, /멈춥니다.*장치 3의 .* 제거합니다/, 'Time limit1 min', '제한 시간1분'],
  ['device_op', /^Replica groups that node-2 leads are unavailable.*is not moved.*safe to remove/, /^node-2 노드가 리더인 .* 사용할 수 없습니다.*옮기지 않으므로.*아닙니다/],
  ['device_op', /^node-2 stops serving reads and writes until you restart it\..*not moved/, /^node-2 노드가 다시 시작할 때까지 .* 멈춥니다.*옮기지 않습니다/, 'Time limit1 min', '제한 시간1분'],
  ['table_split_partition', /^Writes to the upper part of orders:p9007199254740993 stop/, /^orders:p9007199254740993 파티션의 .* 쓰기가 잠시 멈춥니다/, 'Split at keyMiddle key', '나눌 키가운데 키'],
  ['table_split_partition', /^Writes to the upper part of orders:p3 stop/, /^orders:p3 파티션의 .* 쓰기가 잠시 멈춥니다/, 'Split at key6d3a', '나눌 키6d3a'],
  ['table_compact_vectors', /docs:embedding are merged .* in all partitions/, /^docs:embedding에 .* 모든 파티션에서/],
  ['table_compact_vectors', /docs:embedding:p3 are merged .* in this partition only/, /^docs:embedding:p3에 .* 이 파티션에서만/],
  ['scrub_iops_set', /at most 50,000 disk operations per second.*finds damage later/, /초당 디스크 작업을 최대 50,000회.*손상을 늦게 찾습니다/],
  ['rebalance_throttle_set', /at most 1,000 MB per second on every node that has no limit of its own/, /^자체 한도가 없는 모든 노드에서 .* 초당 최대 1,000 MB/],
  ['rebalance_throttle_set', /on node-2 use at most 10 MB per second.*missing for longer/, /^node-2 노드의 .* 초당 최대 10 MB.*길어집니다/],
  ['rack_drain', /^All nodes in rack rack-b1 are drained at once.*unavailable until.*safe to remove/, /^랙 rack-b1의 모든 노드를 한꺼번에 드레인합니다.*사용할 수 없습니다.*아닙니다/, 'Reasonfloor work', '사유floor work'],
];

const render = (ui: React.ReactElement) => renderUi(ui, { wrapper: NotificationProvider });
const card = (name: string) => screen.findByRole('group', { name });

const expectAlert = (dialog: HTMLElement, text: string) => expect(within(dialog).getByRole('alert')).toHaveTextContent(text);

function openServerDialog(preview = SERVER_PREVIEW, op = SERVER_OP) {
  render(
    <GuardedAdminDialog
      kind="server_confirmation"
      open
      onOpenChange={vi.fn()}
      op={op}
      preview={preview}
      csrfToken="csrf-admin"
    />,
  );
  return screen.getByRole('alertdialog');
}

function openLocalDialog(props: Partial<GuardedLocalAcknowledgementProps> = {}) {
  render(
    <GuardedAdminDialog
      kind="local_acknowledgement"
      open
      onOpenChange={vi.fn()}
      action="RestoreWormSnapshot"
      target="worm-lock-42"
      impact="Restore bucket:finance to generation 42."
      expectedText="worm-lock-42"
      localTimeoutMs={SHIELD_LOCAL_ACK_TIMEOUT_MS}
      onAcknowledge={vi.fn().mockResolvedValue(undefined)}
      {...props}
    />,
  );
  return screen.getByRole('alertdialog');
}

const RUNS: Record<string, string> = {
  'node-7': 'Drain node',
  'worm-lock-42': 'Restore locked snapshot',
  'user:mallory': 'Release blocked account',
};

/** Types the target and returns the button that runs the action. */
function typeTarget(dialog: HTMLElement, value: string) {
  fireEvent.change(within(dialog).getByPlaceholderText(value), { target: { value } });
  return within(dialog).getByRole('button', { name: RUNS[value] });
}

function DiagnosticsHarness({ onSettled = vi.fn() }: { onSettled?: () => void }) {
  const overlays = useAdminOverlays({ session: ADMIN_SESSION, signal: new AbortController().signal });

  return (
    <>
      <button type="button" onClick={() => void overlays.triggerAdminOp(SERVER_OP)}>
        Trigger drain op
      </button>
      <DiagnosticsModals
        session={ADMIN_SESSION}
        clusterSnapshot={FULL_CLUSTER_SNAPSHOT}
        autopilotStatus={null}
        overlays={overlays}
        onNavigate={vi.fn()}
        onRefreshAdminState={onSettled}
      />
    </>
  );
}

describe('GuardedAdminDialog assurance separation & dispatch boundaries', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.previewAdminOp).mockResolvedValue(SERVER_PREVIEW);
    vi.mocked(api.executeAdminOp).mockResolvedValue(SERVER_EXEC_REPLY);
    vi.mocked(api.getShieldStatus).mockResolvedValue({
      policy: DEFAULT_SHIELD_POLICY,
      active_worm_locks: [WORM_LOCK],
      quarantined_principals: [QUARANTINED],
      policy_revision: 7,
      suspected_alerts_total: 1,
    });
    vi.mocked(api.restoreShieldWorm).mockResolvedValue({
      restored: true,
      lock: WORM_LOCK,
      target_scope: 'bucket:finance',
      target_generation: 42,
      restored_at_ms: 1_700_000_010_000,
    });
    vi.mocked(api.unquarantineShieldPrincipal).mockResolvedValue({
      unquarantined: true,
      principal: QUARANTINED,
    });
  });

  afterEach(() => {
    cleanup();
    setLocale('en');
    vi.useRealTimers();
  });

  it.each([
    ['en', 'server', 'Drain node', SERVER_SAYS.en, 'Server confirmation valid for', '45s'],
    ['ko', 'server', '노드 드레인', SERVER_SAYS.ko, '서버 확인 유효 시간', '45s'],
    ['en', 'local', 'Restore locked snapshot', LOCAL_SAYS.en, 'Time left to confirm', '60s'],
    ['ko', 'local', '잠긴 스냅샷 복원', LOCAL_SAYS.ko, '남은 확인 시간', '60s'],
  ] as const)('says in %s what a %s confirmation does and who checked it', (locale, kind, title, says, clock, left) => {
    setLocale(locale);
    const server = kind === 'server';
    const dialog = server ? openServerDialog() : openLocalDialog();
    const other = server ? LOCAL_SAYS[locale] : SERVER_SAYS[locale];

    expect(dialog).toHaveAccessibleName(title);
    expect(dialog).toHaveAccessibleDescription(
      server ? /^(Replica groups that node-7 leads|node-7 노드가 리더인 복제 그룹)/ : 'Restore bucket:finance to generation 42.',
    );
    expect(within(dialog).getByText(says)).toBeInTheDocument();
    expect(within(dialog).queryByText(other)).not.toBeInTheDocument();
    expect(within(dialog).getByText(clock).nextSibling).toHaveTextContent(left);
    expect(within(dialog).queryAllByText(/^(Digest|다이제스트)$/)).toHaveLength(server ? 1 : 0);
    expect(within(dialog).queryAllByText(SERVER_PREVIEW.confirmation_digest)).toHaveLength(server ? 1 : 0);
    const [cancel, run] = within(dialog).getAllByRole('button');
    expect(cancel).toHaveTextContent(/^(Cancel|취소)$/);
    expect(run).toHaveAccessibleName(title);
  });

  it.each(['en', 'ko'] as const)('says in %s what each action that the server previews does, with exact values', (locale) => {
    setLocale(locale);
    const previews = wireContracts.admin_op_previews as AdminOpPreviewReply[];
    expect(previews.map((preview) => preview.action)).toEqual(SAID.map(([action]) => action));
    previews.forEach((preview, i) => {
      const [action, en, ko, enRow = 'Target', koRow = '대상'] = SAID[i];
      const dialog = openServerDialog({ ...preview, expires_at: 0 }, { action } as ConsoleAdminOp);
      expect(dialog).toHaveAccessibleDescription(locale === 'en' ? en : ko);
      expect(dialog.textContent).toContain(locale === 'en' ? enRow : koRow);
      const run = within(dialog).getAllByRole('button')[1];
      expect(run).toBeDisabled();
      fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: preview.target } });
      expect(run).toBeEnabled();
      cleanup();
    });
  });

  const NONE = { segments_sealed: '0', bytes_sealed: '0', compacted_slabs: '0', reclaimed_bytes: '0', inventory: null };
  const FOUND = { indexed_slabs: '48', sealed_slabs_total: '9007199254740993', sealed_bytes_total: '18446744073709551615' };
  const askToSeal = (dry_run: boolean, previewed = dry_run) =>
    openServerDialog({ ...SERVER_PREVIEW, action: 'seal_segment', impact: { dry_run: previewed } }, { action: 'seal_segment', target_node_id: 'node-7', dry_run });
  const seal = async (dryRun: boolean, payload: unknown) => {
    vi.mocked(api.executeAdminOp).mockResolvedValue({ ok: true, audit_seq: 7, detail: 'sealed segments=5', payload_json: typeof payload === 'object' ? JSON.stringify(payload) : (payload as undefined) });
    const dialog = askToSeal(dryRun);
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'node-7' } });
    fireEvent.click(within(dialog).getAllByRole('button')[1]);
    return screen.findByRole('group');
  };

  it.each<['en' | 'ko', boolean, object, string, string]>([
    ['en', true, { ...NONE, inventory: FOUND }, 'Close data segment (test run): donenode-7 · Test run · audit #7Test run: nothing was closed or compacted. The totals count from the start of the node.', '48|9,007,199,254,740,993|18,446,744,073,709,551,615'],
    ['ko', true, { ...NONE, inventory: FOUND }, '데이터 세그먼트 닫기 (시험 실행): 완료node-7 · 시험 실행 · 감사 기록 #7시험 실행이므로 아무것도 닫거나 정리하지 않았습니다. 누적값은 노드가 시작한 뒤부터 셉니다.', '48|9,007,199,254,740,993|18,446,744,073,709,551,615'],
    ['en', false, NONE, 'Close data segment: donenode-7 · Real run · audit #7The active segment held no data, so nothing was closed. No closed segment needed compacting.', '0|0|0|0'],
    ['en', false, { ...NONE, segments_sealed: '1', bytes_sealed: '9007199254740993' }, 'Close data segment: donenode-7 · Real run · audit #7The active segment was closed. No closed segment needed compacting.', '1|9,007,199,254,740,993|0|0'],
    ['ko', false, { ...NONE, segments_sealed: '1', bytes_sealed: '8', compacted_slabs: '2', reclaimed_bytes: '6' }, '데이터 세그먼트 닫기: 완료node-7 · 실제 실행 · 감사 기록 #7활성 세그먼트를 닫았습니다. 닫힌 세그먼트를 정리했습니다.', '1|8|2|6'],
  ])('says in %s with dry_run %s what closing a segment did, in exact counts: %j', async (locale, dryRun, report, said, values) => {
    setLocale(locale);
    const result = await seal(dryRun, report);
    expect(result.textContent!.startsWith(said)).toBe(true);
    expect(result).not.toHaveTextContent('sealed segments');
    expect(result).toHaveAttribute('data-notify-timer');
    expect(within(result).getAllByRole('definition').map((value) => value.textContent).join('|')).toBe(values);
  });

  it.each<[boolean, unknown]>([
    [true, undefined], [false, null], [false, 'sealed segments=5'], [false, []], [true, NONE], [false, { ...NONE, inventory: FOUND }],
    [true, { ...NONE, segments_sealed: '1', inventory: FOUND }], [true, { ...NONE, inventory: { ...FOUND, indexed_slabs: 48 } }],
    [false, { ...NONE, bytes_sealed: undefined }], [false, { ...NONE, compacted_slabs: '-1' }], [false, { ...NONE, detail: '' }],
  ])('invents no count when a reply with dry_run %s has the report %j', async (dryRun, payload) => {
    const result = await seal(dryRun, payload);
    fireEvent.click(within(result).getByRole('button', { name: 'Show details' })); // Only a card that stays has it.
    expect(result).toHaveTextContent(/^Close data segment.*: donenode-7.*audit #7.*report of the node is unavailable.*sealed segments=5Copy all$/);
    expect(within(result).queryByRole('definition')).not.toBeInTheDocument();
  });

  it('does not ask for a real run with the preview of a test run', () => expect(() => askToSeal(false, true)).toThrow(/alertdialog/));

  it.each<[string, object]>([
    ['prose', { impact: 'Drain node-7.' }],
    ['no impact', { impact: undefined }],
    ['a missing value', { impact: {} }],
    ['a value of another type', { impact: { reason: 7 } }],
    ['a value that this console does not know', { impact: { reason: '', force: true } }],
    ['another action', { action: 'node_cordon' }],
    ['an unknown action', { action: 'node_erase' }],
  ])('refuses a preview with %s and asks only with a new one that fits', async (_, wrong) => {
    vi.mocked(api.previewAdminOp).mockRejectedValueOnce(new api.ApiError(503))
      .mockResolvedValueOnce({ ...SERVER_PREVIEW, ...wrong } as AdminOpPreviewReply);
    render(<DiagnosticsHarness />);
    const start = () => fireEvent.click(screen.getByRole('button', { name: 'Trigger drain op' }));
    for (const count of [1, 2]) {
      start();
      await waitFor(() => expect(screen.getAllByRole('group', { name: 'Drain node: failed' })).toHaveLength(count));
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    }
    expect(screen.getAllByRole('group')[1]).toHaveTextContent(/cannot be run\. Nothing has been changed\.$/);
    start();
    expect(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    expect(api.executeAdminOp).not.toHaveBeenCalled();
  });

  it('expires local_acknowledgement with local timeout messaging and blocks submission', () => {
    vi.useFakeTimers();
    const onAcknowledge = vi.fn().mockResolvedValue(undefined);

    const dialog = openLocalDialog({ localTimeoutMs: 2_000, onAcknowledge });
    const executeBtn = typeTarget(dialog, 'worm-lock-42');
    expect(executeBtn).toBeEnabled();

    act(() => {
      vi.advanceTimersByTime(2_000);
    });

    expect(within(dialog).getByText('0s')).toBeInTheDocument();
    expect(executeBtn).toBeDisabled();
    expectAlert(dialog, 'The time to confirm is over. Close this dialog and open it again.');
    expect(within(dialog).queryByText(/server confirmation has expired/i)).not.toBeInTheDocument();
    fireEvent.click(executeBtn);
    expect(onAcknowledge).not.toHaveBeenCalled();
  });

  it('tracks elapsed wall-clock time for local_acknowledgement when interval callbacks are delayed', () => {
    vi.useFakeTimers();
    const startMs = 1_700_000_000_000;
    vi.setSystemTime(startMs);
    const onAcknowledge = vi.fn().mockResolvedValue(undefined);

    const dialog = openLocalDialog({ onAcknowledge });
    expect(within(dialog).getByText('60s')).toBeInTheDocument();

    // Simulate a backgrounded/throttled tab: 44s of wall-clock time elapse without
    // interval callbacks firing, then a single 1s interval tick runs at +45s.
    act(() => {
      vi.setSystemTime(startMs + 44_000);
      vi.advanceTimersByTime(1_000);
    });

    expect(within(dialog).getByText('15s')).toBeInTheDocument();

    // Another delayed interval callback fires after the 60s deadline has passed.
    act(() => {
      vi.setSystemTime(startMs + 60_000);
      vi.advanceTimersByTime(1_000);
    });

    expect(within(dialog).getByText('0s')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Restore locked snapshot' })).toBeDisabled();
    expectAlert(dialog, 'The time to confirm is over. Close this dialog and open it again.');
  });

  it('blocks local_acknowledgement submission against the deadline even if no interval tick fired', () => {
    vi.useFakeTimers();
    const startMs = 1_700_000_000_000;
    vi.setSystemTime(startMs);
    const onAcknowledge = vi.fn().mockResolvedValue(undefined);

    const dialog = openLocalDialog({ onAcknowledge });
    const executeBtn = typeTarget(dialog, 'worm-lock-42');
    expect(executeBtn).toBeEnabled();

    // Advance wall-clock time past the 60s deadline without running any interval callback.
    vi.setSystemTime(startMs + SHIELD_LOCAL_ACK_TIMEOUT_MS + 1_000);
    fireEvent.click(executeBtn);

    expect(onAcknowledge).not.toHaveBeenCalled();
    expect(within(dialog).getByText('0s')).toBeInTheDocument();
    expect(executeBtn).toBeDisabled();
    expectAlert(dialog, 'The time to confirm is over. Close this dialog and open it again.');
  });

  it('starts expired when localTimeoutMs is non-positive and blocks submission', () => {
    const onAcknowledge = vi.fn().mockResolvedValue(undefined);

    const dialog = openLocalDialog({ localTimeoutMs: 0, onAcknowledge });
    const executeBtn = typeTarget(dialog, 'worm-lock-42');
    expect(within(dialog).getByText('0s')).toBeInTheDocument();
    expect(executeBtn).toBeDisabled();
    expectAlert(dialog, 'The time to confirm is over. Close this dialog and open it again.');
    fireEvent.click(executeBtn);
    expect(onAcknowledge).not.toHaveBeenCalled();
  });

  it('expires server_confirmation with token expiry messaging and blocks execution', () => {
    vi.useFakeTimers();

    const dialog = openServerDialog({ ...SERVER_PREVIEW, ttl_seconds: 2 });
    const executeBtn = typeTarget(dialog, 'node-7');
    expect(executeBtn).toBeEnabled();

    act(() => {
      vi.advanceTimersByTime(2_000);
    });

    expect(within(dialog).getByText('0s')).toBeInTheDocument();
    expect(executeBtn).toBeDisabled();
    expectAlert(dialog, 'The server confirmation has expired. Close this dialog and open it again to get a new one.');
    expect(within(dialog).queryByText(/time to confirm is over/i)).not.toBeInTheDocument();
    fireEvent.click(executeBtn);
    expect(api.executeAdminOp).not.toHaveBeenCalled();
  });

  it.each([
    ['en', 'Drain node: failed', /Part of it may have taken effect/, 'audit #17'],
    ['ko', '노드 드레인: 실패', /일부가 이미 반영되었을 수 있습니다/, '감사 기록 #17'],
  ] as const)('closes on an unsuccessful result, tells it on a card in %s, and keeps nothing of it for the next target', async (locale, title, warning, entry) => {
    setLocale(locale);
    const detail = 'io error: <b>compaction</b> failed\n  slab=7';
    vi.mocked(api.executeAdminOp).mockResolvedValue({ ok: false, audit_seq: 17, detail });
    const onSettled = vi.fn();
    render(<DiagnosticsHarness onSettled={onSettled} />);
    const opener = screen.getByRole('button', { name: 'Trigger drain op' });
    opener.focus();
    fireEvent.click(opener);
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'node-7' } });
    fireEvent.click(within(dialog).getAllByRole('button').at(-1)!);
    const result = await card(title);
    expect(dialog).not.toBeInTheDocument();
    await waitFor(() => expect(opener).toHaveFocus());
    expect(result).toHaveTextContent(warning);
    expect(result).toHaveTextContent(`node-7 · ${entry}`);
    fireEvent.click(within(result).getAllByRole('button')[0]);
    expect(within(result).getByText((_, element) => element?.textContent === detail)).toBeInTheDocument();
    expect(onSettled).toHaveBeenCalledOnce();

    vi.mocked(api.previewAdminOp).mockResolvedValue({ ...SERVER_PREVIEW, target: 'node-8', expected_confirmation: 'node-8' });
    fireEvent.click(opener);
    const next = await screen.findByRole('alertdialog');
    expect(within(next).getByRole('textbox')).toHaveValue('');
    expect(next).not.toHaveTextContent(/node-7|compaction|#17/);
    expect(result).toBeInTheDocument();
    expect(api.executeAdminOp).toHaveBeenCalledOnce();
  });

  it.each([
    [403, 'Release blocked account: refused', false],
    [500, 'Release blocked account: failed', true],
  ])('closes a local acknowledgement on HTTP %i and claims an effect only where there may be one', async (status, title, effect) => {
    const onOpenChange = vi.fn();
    const dialog = openLocalDialog({
      action: 'UnquarantinePrincipal', target: 'user:mallory', expectedText: 'user:mallory', onOpenChange,
      onAcknowledge: vi.fn().mockRejectedValue(new api.ApiError(status)),
    });
    fireEvent.click(typeTarget(dialog, 'user:mallory'));
    const result = await card(title);
    expect(onOpenChange).toHaveBeenCalledExactlyOnceWith(false);
    expect(result).toHaveTextContent('user:mallory');
    expect(/Part of it/.test(result.textContent!)).toBe(effect);
    expect(result).not.toHaveTextContent(/token/i);
  });

  it('dispatch boundary: Shield calls only its action endpoint and never admin ops preview/execute', async () => {
    render(
      <TooltipProvider>
        <ShieldSection csrfToken="csrf-admin" signal={new AbortController().signal} />
      </TooltipProvider>,
    );

    fireEvent.click(await screen.findByRole('button', { name: 'Restore' }));
    const restoreDialog = await screen.findByRole('alertdialog');
    expect(within(restoreDialog).getByText(LOCAL_SAYS.en)).toBeInTheDocument();
    expect(within(restoreDialog).queryByText('Digest')).not.toBeInTheDocument();
    expect(api.previewAdminOp).not.toHaveBeenCalled();

    fireEvent.click(typeTarget(restoreDialog, 'worm-lock-42'));

    await waitFor(() =>
      expect(api.restoreShieldWorm).toHaveBeenCalledExactlyOnceWith(
        expect.objectContaining({
          lock_id: 'worm-lock-42',
          target_scope: 'bucket:finance',
          target_generation: 42,
        }),
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(api.previewAdminOp).not.toHaveBeenCalled();
    expect(api.executeAdminOp).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Release' }));
    const releaseDialog = await screen.findByRole('alertdialog');
    expect(within(releaseDialog).getByText(LOCAL_SAYS.en)).toBeInTheDocument();
    fireEvent.click(typeTarget(releaseDialog, 'user:mallory'));

    await waitFor(() =>
      expect(api.unquarantineShieldPrincipal).toHaveBeenCalledExactlyOnceWith(
        'user:mallory',
        'csrf-admin',
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(api.previewAdminOp).not.toHaveBeenCalled();
    expect(api.executeAdminOp).not.toHaveBeenCalled();
  });

  it('dispatch boundary: Diagnostics calls previewAdminOp then executeAdminOp with backend preview token', async () => {
    const onSettled = vi.fn();
    render(<DiagnosticsHarness onSettled={onSettled} />);

    fireEvent.click(screen.getByRole('button', { name: 'Trigger drain op' }));
    const dialog = await screen.findByRole('alertdialog');

    expect(api.previewAdminOp).toHaveBeenCalledExactlyOnceWith(
      SERVER_OP,
      ADMIN_SESSION.csrf_token,
      { signal: expect.any(AbortSignal) },
    );
    expect(within(dialog).getByText(SERVER_SAYS.en)).toBeInTheDocument();
    expect(within(dialog).getByText('Digest')).toBeInTheDocument();
    expect(within(dialog).getByText(SERVER_PREVIEW.confirmation_digest)).toBeInTheDocument();

    fireEvent.click(typeTarget(dialog, 'node-7'));

    await waitFor(() =>
      expect(api.executeAdminOp).toHaveBeenCalledExactlyOnceWith(
        SERVER_OP,
        SERVER_PREVIEW.confirmation_token,
        'node-7',
        ADMIN_SESSION.csrf_token,
        { signal: expect.any(AbortSignal) },
      ),
    );
    expect(await card('Drain node: done')).toHaveTextContent('node-7 · audit #91');
    expect(onSettled).toHaveBeenCalledOnce();
    expect(api.restoreShieldWorm).not.toHaveBeenCalled();
    expect(api.unquarantineShieldPrincipal).not.toHaveBeenCalled();
  });
});

describe('Guarded dialog in motion', () => {
  const server = { kind: 'server_confirmation', op: SERVER_OP, preview: SERVER_PREVIEW, csrfToken: 't' } as const;
  const dialog = (open: boolean) => (
    <MotionRoot>
      <button type="button">Drain</button>
      <GuardedAdminDialog {...server} open={open} onOpenChange={() => {}} />
    </MotionRoot>
  );
  const button = (name: string) => screen.getByRole('button', { name });
  const picture = () => document.querySelector<HTMLElement>('[inert]:has(input)')!;
  const confirm = async () => {
    expect(button('Cancel')).toHaveFocus();
    fireEvent.change(screen.getByRole('textbox'), { target: { value: 'node-7' } });
    fireEvent.click(button('Drain node'));
    await waitFor(() => expect(button('Drain node')).toBeEnabled());
  };
  beforeEach(() => {
    // jsdom reports no paint.
    const Paints = vi.fn(function (report: (list: object) => void) {
      queueMicrotask(() => report({ getEntriesByName: () => ['paint'] }));
      return { observe() {}, disconnect() {} };
    });
    vi.stubGlobal('PerformanceObserver', Paints);
    vi.mocked(api.executeAdminOp).mockReset().mockResolvedValue(SERVER_EXEC_REPLY);
  });
  afterEach(() => vi.unstubAllGlobals());

  it('works at rest when the feature chunk cannot load', async () => {
    const load = vi.fn(() => Promise.reject(new Error('blocked')));
    vi.doMock('@/components/ui/features', load);
    const { rerender } = render(dialog(false));
    button('Drain').focus();
    await waitFor(() => expect(load).toHaveBeenCalled());
    vi.doUnmock('@/components/ui/features');
    rerender(dialog(true));
    expect(screen.getByRole('alertdialog')).toHaveStyle({ opacity: '1', transform: 'none' });
    await confirm();
    rerender(dialog(false));
    expect(picture()).toBeNull();
    await waitFor(() => expect(button('Drain')).toHaveFocus());
    expect(api.executeAdminOp).toHaveBeenCalledOnce();
  });

  it('leaves only an inert picture that cannot submit, returns focus, and opens again empty', async () => {
    const { rerender } = render(dialog(false));
    button('Drain').focus();
    // Polls: Testing Library would run this again for each change it makes.
    await vi.waitFor(() => {
      rerender(dialog(true));
      rerender(dialog(false));
      expect(picture()).not.toBeNull();
    });
    await waitFor(() => expect(button('Drain')).toHaveFocus());
    rerender(dialog(true));
    await confirm();
    rerender(dialog(false));
    expect(within(picture()).getByDisplayValue('node-7')).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    fireEvent.click(within(picture()).getByText('Drain node', { selector: 'button' }));
    expect(api.executeAdminOp).toHaveBeenCalledOnce();
    rerender(dialog(true));
    expect(picture()).toBeNull();
    expect(screen.getByRole('textbox')).toHaveValue('');
    expect(button('Drain node')).toBeDisabled();
    vi.stubGlobal('matchMedia', (media: string) => ({ media, matches: media.includes('reduced-motion') }));
    rerender(dialog(false));
    expect(document.querySelector('[inert]')).toBeNull();
  });
});

vi.mock('@/components/auth/LoginView', () => ({
  LoginView: ({ onLoginSuccess }: { onLoginSuccess: () => void }) => (
    <button onClick={onLoginSuccess}>Confirm new login</button>
  ),
}));


describe('Console session ownership', () => {
  afterEach(() => {
    cleanup();
    vi.resetAllMocks();
    vi.useRealTimers();
  });

  it.each(['success', 'failure'])('ignores delayed Shield save %s after logout and another login', async (outcome) => {
    const pending = createDeferred<ShieldPolicyReply>();
    const next = { ...ADMIN_SESSION, principal: 'juniper-482', csrf_token: 'fresh' };
    vi.mocked(api.getSession).mockResolvedValueOnce(ADMIN_SESSION).mockResolvedValueOnce(next);
    vi.mocked(api.logout).mockResolvedValue(null);
    vi.mocked(api.getShieldStatus).mockResolvedValue({
      policy: DEFAULT_SHIELD_POLICY, policy_revision: 7,
      active_worm_locks: [], quarantined_principals: [], suspected_alerts_total: 0,
    });
    vi.mocked(api.updateShieldPolicy).mockReturnValueOnce(pending.promise);

    render(
      <SessionBoundary>
        {(state) => (
          <>
            <span>{state.session.principal}</span>
            <button onClick={state.handleSignOut}>Exit</button>
            <ShieldSection csrfToken={state.session.csrf_token} signal={state.signal} />
          </>
        )}
      </SessionBoundary>,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Save rules' }));
    const signal = vi.mocked(api.updateShieldPolicy).mock.calls[0][2]?.signal;
    expect(signal?.aborted).toBe(false);
    expect(vi.mocked(api.getShieldStatus).mock.calls[0][0]?.signal).toBe(signal);
    fireEvent.click(screen.getByText('Exit'));
    expect(signal?.aborted).toBe(true);
    fireEvent.click(await screen.findByText('Confirm new login'));
    await screen.findByText(next.principal);
    expect(vi.mocked(api.getShieldStatus).mock.calls[1][0]?.signal?.aborted).toBe(false);
    await act(async () => {
      if (outcome === 'success') pending.resolve({ policy: DEFAULT_SHIELD_POLICY, policy_revision: 8 });
      else pending.reject(new api.ApiError(409));
    });
    expect(document.querySelector('[data-notify-id]')).toBeNull();
    expect(screen.getByRole('button', { name: 'Save rules' })).toBeEnabled();
  });

  it.each(['logout', 'expiry'])('discards delayed reads and writes after %s', async (exit) => {
    const confirmation = createDeferred<typeof ADMIN_SESSION>();
    const preview = createDeferred<AdminOpPreviewReply>();
    const signOut = createDeferred<null>();
    const next = { ...ADMIN_SESSION, principal: 'juniper-482', csrf_token: 'fresh' };
    vi.mocked(api.getSession)
      .mockResolvedValueOnce(ADMIN_SESSION)
      .mockReturnValueOnce(confirmation.promise);
    vi.mocked(api.previewAdminOp).mockReturnValueOnce(preview.promise);
    vi.mocked(api.logout).mockReturnValueOnce(signOut.promise);

    function Workspace({ state }: { state: ReadySession }) {
      const overlays = useAdminOverlays({ session: state.session, signal: state.signal });
      const { failed } = useNotifications();
      return (
        <>
          <span>{state.session.principal}</span>
          <input aria-label="draft" />
          <button onClick={() => { overlays.setDoctorOpen(true); failed({ action: 'Old' }, null); }}>Open</button>
          <button onClick={() => void overlays.triggerAdminOp(SERVER_OP)}>Preview</button>
          <button onClick={exit === 'logout' ? state.handleSignOut : state.handleSessionExpired}>
            Exit
          </button>
          {overlays.doctorOpen && <span>Old diagnostics</span>}
          {overlays.guardedOpen && <span>Old preview</span>}
        </>
      );
    }
    render(<SessionBoundary>{(state) => <Workspace state={state} />}</SessionBoundary>);
    await screen.findByText(ADMIN_SESSION.principal);
    fireEvent.change(screen.getByLabelText('draft'), { target: { value: 'private' } });
    fireEvent.click(screen.getByText('Open'));
    fireEvent.click(screen.getByText('Preview'));
    const signal = vi.mocked(api.previewAdminOp).mock.calls[0][2]?.signal;
    fireEvent.click(screen.getByText('Exit'));
    expect(signal?.aborted).toBe(true);
    expect(screen.queryByText('Old diagnostics')).toBeNull();
    expect(screen.queryByLabelText('draft')).toBeNull();
    if (exit === 'logout') {
      expect(api.logout).toHaveBeenCalledWith(ADMIN_SESSION.csrf_token, expect.anything());
      await act(async () => signOut.resolve(null));
    } else {
      expect(api.logout).not.toHaveBeenCalled();
    }
    fireEvent.click(await screen.findByText('Confirm new login'));
    expect(screen.queryByLabelText('draft')).toBeNull();
    await act(async () => confirmation.resolve(next));
    expect(screen.getByText(next.principal)).toBeInTheDocument();
    await act(async () => preview.resolve(SERVER_PREVIEW));
    expect(screen.getByLabelText('draft')).toHaveValue('');
    expect(screen.queryByText('Old diagnostics')).toBeNull();
    expect(screen.queryByText('Old preview')).toBeNull();
    expect(screen.queryByRole('group')).not.toBeInTheDocument();
  });

  it('revokes a user session on inventory 401 and ignores late catalog results', async () => {
    const old = createDeferred<Awaited<ReturnType<typeof api.getCatalog>>>();
    vi.mocked(api.getSession)
      .mockResolvedValueOnce(USER_SESSION)
      .mockResolvedValueOnce({ ...USER_SESSION, principal: 'kestrel-928' });
    vi.mocked(api.getCatalog)
      .mockReturnValueOnce(old.promise)
      .mockResolvedValueOnce({ buckets: ['night-bloom'], prefixes: [], objects: [] });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [] });
    vi.mocked(api.getShares).mockResolvedValue({ shares: [] });
    vi.mocked(api.getRegistry).mockResolvedValue({ configured: true, items: [] });
    vi.mocked(api.getUserVolumes)
      .mockRejectedValueOnce(new api.ApiError(401))
      .mockResolvedValueOnce({ volumes: [] });

    function Inventory({ state }: { state: ReadySession }) {
      const { inventory } = useUserInventory({
        phase: state.phase,
        session: state.session,
        onSessionExpired: state.handleSessionExpired,
      });
      return <span>{inventory.buckets.join(',')}</span>;
    }
    render(<SessionBoundary>{(state) => <Inventory state={state} />}</SessionBoundary>);
    fireEvent.click(await screen.findByText('Confirm new login'));
    expect(vi.mocked(api.getCatalog).mock.calls[0][1]?.signal?.aborted).toBe(true);
    await screen.findByText('night-bloom');
    await act(async () => old.resolve({ buckets: ['private-old'], prefixes: [], objects: [] }));
    expect(screen.getByText('night-bloom')).toBeInTheDocument();
    expect(screen.queryByText('private-old')).toBeNull();
  });

  it('ignores superseded confirmation, old expiry and logout failure after replacement', async () => {
    const delayed = createDeferred<typeof ADMIN_SESSION>();
    const signOut = createDeferred<null>();
    const next = { ...ADMIN_SESSION, principal: 'willow-73' };
    vi.mocked(api.getSession)
      .mockReturnValueOnce(delayed.promise)
      .mockResolvedValueOnce(ADMIN_SESSION)
      .mockResolvedValueOnce(next);
    vi.mocked(api.logout).mockReturnValueOnce(
      signOut.promise.then(() => {
        throw new Error('offline');
      }),
    );
    const { result, unmount } = renderHook(() => useConsoleSession());
    await act(async () => result.current.boot());
    const previous = result.current;
    act(() => {
      void previous.handleSignOut();
    });
    expect(result.current.session).toBeNull();
    await act(async () => result.current.boot());
    await act(async () => {
      previous.handleSessionExpired();
      delayed.resolve(ADMIN_SESSION);
      signOut.resolve(null);
    });
    expect(result.current.session).toEqual(next);
    expect(api.getAuthStatus).not.toHaveBeenCalled();
    const signal = result.current.signal;
    unmount();
    expect(signal.aborted).toBe(true);
  });

  it('revokes access at the expiry boundary even when status cannot load', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_800_000_000_000);
    vi.mocked(api.getSession).mockResolvedValueOnce({
      ...ADMIN_SESSION,
      expires_at: 1_800_000_001,
    });
    vi.mocked(api.getAuthStatus).mockRejectedValueOnce(new Error('offline'));
    const { result } = renderHook(() => useConsoleSession());
    await act(async () => {
      await vi.advanceTimersByTimeAsync(999);
    });
    expect(result.current.phase).toBe('ready');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(result.current.session).toBeNull();
    expect(result.current.phase).toBe('offline');
  });
});
