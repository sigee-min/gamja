import { useState, type FormEvent } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import * as adminApi from '@/components/admin/adminApi';
import { BranchCreateDialog } from '@/components/admin/branches/BranchCreateDialog';
import { BranchMergeDialog } from '@/components/admin/branches/BranchMergeDialog';
import { BranchTimeTravelBar } from '@/components/shared/BranchTimeTravelBar';
import { FormField } from '@/components/shared/FormField';
import { NotificationProvider } from '@/components/shared/notifications';
import { ProjectionMountDialog } from '@/components/shared/ProjectionMountDialog';
import { AutoRagPolicySheet } from '@/components/shared/auto-rag/AutoRagPolicySheet';
import { createInitialAutoRagForm } from '@/components/shared/auto-rag/autoRagForm';
import { Input } from '@/components/ui/input';
import * as api from '@/lib/api';
import { ScheduleCreateSheet } from '@/views/admin/automation/ScheduleCreateSheet';
import { IlmPolicyCard } from '@/views/admin/data/IlmPolicyCard';
import { TenantQuotaCard } from '@/views/admin/data/TenantQuotaCard';
import { CreateSheet } from '@/views/user/webhooks/CreateSheet';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  listUserBranches: vi.fn(),
}));

vi.mock('@/components/admin/adminApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/components/admin/adminApi')>()),
  saveBackupSchedule: vi.fn(),
  saveIlmPolicy: vi.fn(),
  saveQuota: vi.fn(),
}));

type User = ReturnType<typeof userEvent.setup>;
type Scope = ReturnType<typeof within>;

async function expectNativeField(
  user: User,
  scope: Scope,
  name: string,
  role: 'textbox' | 'spinbutton' | 'password' = 'textbox',
) {
  // Password inputs have no implicit ARIA role.
  const input =
    role === 'password'
      ? scope.getByLabelText(name, { selector: 'input[type="password"]' })
      : scope.getByRole(role, { name, exact: true });
  const label = scope.getByText(name, { selector: 'label', exact: true });

  expect(input).toHaveAccessibleName(name);
  expect(scope.getByLabelText(name, { exact: true })).toBe(input);
  expect(input.id).not.toBe('');
  expect((label as HTMLLabelElement).control).toBe(input);
  input.blur(); // Do not pass merely because the dialog initially focused this input.
  expect(input).not.toHaveFocus();
  await user.click(label);
  expect(input).toHaveFocus();
  return input;
}

function expectUniqueFieldIds(fields: HTMLElement[]) {
  const ids = fields.map((field) => field.id);
  expect(ids).not.toContain('');
  expect(new Set(ids).size).toBe(fields.length);
}

function expectLabelledControl(scope: Scope, role: 'combobox' | 'switch', name: string) {
  const control = scope.getByRole(role, { name, exact: true });
  const label = scope.getByText(name, { selector: 'label', exact: true });
  expect(control).toHaveAttribute('aria-labelledby', label.id);
  expect(control).not.toHaveAttribute('aria-label');
  return control;
}

async function selectOption(user: User, scope: Scope, name: string, option: string) {
  const select = expectLabelledControl(scope, 'combobox', name);
  await user.click(select);
  await user.click(await screen.findByRole('option', { name: option }));
  expect(select).toHaveTextContent(option);
}

describe('FormField accessibility', () => {
  it('associates repeated labels with unique controls and preserves their IDs on rerender', async () => {
    const user = userEvent.setup();
    function RepeatedFields({ label }: { label: string }) {
      return (
        <>
          <section aria-label="First">
            <FormField label={label}>{({ id }) => <Input id={id} />}</FormField>
          </section>
          <section aria-label="Second">
            <FormField label={label}>{({ id }) => <Input id={id} />}</FormField>
          </section>
        </>
      );
    }

    const { rerender } = render(<RepeatedFields label="Name" />);
    const first = within(screen.getByRole('region', { name: 'First' }));
    const second = within(screen.getByRole('region', { name: 'Second' }));
    const firstInput = await expectNativeField(user, first, 'Name');
    const secondInput = await expectNativeField(user, second, 'Name');
    const firstId = firstInput.id;
    const secondId = secondInput.id;
    expect(firstId).not.toBe(secondId);

    rerender(<RepeatedFields label="Updated name" />);
    expect(first.getByRole('textbox', { name: 'Updated name' })).toHaveAttribute('id', firstId);
    expect(second.getByRole('textbox', { name: 'Updated name' })).toHaveAttribute('id', secondId);
  });

  it('labels every admin branch creation field and retains as-of validation', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn().mockResolvedValue(false);
    render(
      <BranchCreateDialog
        open
        onOpenChange={vi.fn()}
        defaultScopeKind="table"
        branches={[]}
        busy={false}
        onSubmit={onSubmit}
      />,
    );
    const dialog = within(screen.getByRole('dialog'));
    await user.type(await expectNativeField(user, dialog, 'Branch ID'), 'exp/accessibility');
    await user.type(await expectNativeField(user, dialog, 'Scope target'), 'docs');
    await selectOption(user, dialog, 'Scope kind', 'Bucket');
    expectLabelledControl(dialog, 'combobox', 'Parent branch');

    const asOf = await expectNativeField(user, dialog, 'As-Of (ms)');
    await user.type(asOf, '0');
    expect(asOf).toHaveAttribute('aria-invalid', 'true');
    expect(dialog.getByRole('alert')).toHaveTextContent(/positive integer/i);
    const submit = dialog.getByRole('button', { name: 'Create' });
    expect(submit).toBeDisabled();
    expect(onSubmit).not.toHaveBeenCalled();
    await user.clear(asOf);
    await user.type(asOf, '1700000000500');
    expect(asOf).toHaveAttribute('aria-invalid', 'false');
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    await user.click(submit);
    expect(onSubmit).toHaveBeenCalledWith({
      branchId: 'exp/accessibility',
      parentBranch: 'main',
      scopeKind: 'bucket',
      scopeTarget: 'docs',
      asOfRaw: '1700000000500',
    });
  });

  it('links both merge selects to their visible labels', async () => {
    const user = userEvent.setup();
    function Merge() {
      const [strategy, setStrategy] = useState<'fail_on_conflict' | 'prefer_branch' | 'prefer_main'>(
        'fail_on_conflict',
      );
      return (
        <BranchMergeDialog
          source={{
            branch_id: 'exp/accessibility',
            parent_branch: null,
            scope: { kind: 'table', target: 'docs' },
            base_generation: 1,
            base_timestamp_ms: 1700000000000,
            created_at_ms: 1700000000000,
            overlay_key_count: 0,
            status: 'active',
          }}
          target="main"
          strategy={strategy}
          branches={[]}
          busy={false}
          conflictReport={null}
          onTargetChange={vi.fn()}
          onStrategyChange={setStrategy}
          onSubmit={vi.fn()}
          onClose={vi.fn()}
        />
      );
    }
    render(<Merge />);
    const dialog = within(screen.getByRole('dialog'));
    expectLabelledControl(dialog, 'combobox', 'Merge target branch');
    await selectOption(user, dialog, 'Merge strategy', 'prefer_branch');
  });

  it('links the user branch dialog labels without weakening as-of validation', async () => {
    const user = userEvent.setup();
    vi.mocked(api.listUserBranches).mockResolvedValue([]);
    render(
      <NotificationProvider>
        <BranchTimeTravelBar
          csrfToken="csrf"
          locale="en"
          scope={{ kind: 'bucket', target: 'docs' }}
          selectedBranch="main"
          onSelectBranch={vi.fn()}
          asOfInput=""
          onAsOfInputChange={vi.fn()}
        />
      </NotificationProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'New branch' }));
    const dialog = within(screen.getByRole('dialog'));
    await user.type(await expectNativeField(user, dialog, 'Branch ID'), 'exp/accessibility');
    expectLabelledControl(dialog, 'combobox', 'Parent branch');

    const asOf = await expectNativeField(user, dialog, 'As-Of (ms)');
    await user.type(asOf, '1.5');
    expect(asOf).toHaveAttribute('aria-invalid', 'true');
    expect(dialog.getByRole('alert')).toHaveTextContent(/positive integer/i);
    const submit = dialog.getByRole('button', { name: 'Create' });
    expect(submit).toBeDisabled();
    await user.clear(asOf);
    expect(asOf).toHaveAttribute('aria-invalid', 'false');
    expect(dialog.queryByRole('alert')).not.toBeInTheDocument();
    expect(submit).toBeEnabled();
  });

  it('labels Auto-RAG inputs in BM25 and hybrid modes without weakening prefix validation', async () => {
    const user = userEvent.setup();
    const onSubmit = vi.fn((event: FormEvent) => event.preventDefault());
    function Policy() {
      const [form, setForm] = useState(() => createInitialAutoRagForm('docs', []));
      return (
        <AutoRagPolicySheet
          open
          onOpenChange={vi.fn()}
          mode="create"
          form={form}
          onPatch={(patch) => setForm((previous) => ({ ...previous, ...patch }))}
          existingPolicy={null}
          collidingPolicy={null}
          suggestedPolicyId={form.policyId}
          catalogStatus="ready"
          onUseSuggestedId={vi.fn()}
          onLoadExistingPolicy={vi.fn()}
          allowUnverifiedSave={false}
          onAllowUnverifiedSaveChange={vi.fn()}
          locale="en"
          busy={false}
          onSubmit={onSubmit}
        />
      );
    }
    render(<Policy />);
    const dialog = within(screen.getByRole('dialog'));
    for (const name of ['Policy ID', 'Source Bucket', 'Target Table']) {
      await expectNativeField(user, dialog, name);
    }
    const prefix = await expectNativeField(user, dialog, 'Prefix Filter');
    const prefixId = prefix.id;
    const prefixHint = 'Spaces are literal. Leave empty for the whole bucket.';
    const save = dialog.getByRole('button', { name: 'Create Policy' });
    expect(prefix).toHaveAccessibleDescription(prefixHint);
    await user.paste('docs/\nnotes');
    expect(prefix).toHaveValue('docs/\nnotes');
    expect(prefix).toHaveAttribute('aria-invalid', 'true');
    expect(prefix).toHaveAccessibleDescription(
      /Spaces are literal.*Prefix must not contain control characters/,
    );
    expect(save).toBeDisabled();
    const policyForm = prefix.closest('form');
    if (!policyForm) throw new Error('Missing policy form');
    fireEvent.submit(policyForm);
    expect(onSubmit).not.toHaveBeenCalled();
    await user.clear(prefix);
    await user.paste(' docs/ ');
    expect(prefix).toHaveValue(' docs/ ');
    expect(prefix).toHaveAttribute('id', prefixId);
    expect(prefix).toHaveAttribute('aria-invalid', 'false');
    expect(prefix).toHaveAccessibleDescription(prefixHint);
    expect(save).toBeEnabled();
    fireEvent.submit(policyForm);
    expect(onSubmit).toHaveBeenCalledOnce();

    await expectNativeField(user, dialog, 'Chunk Tokens', 'spinbutton');
    await expectNativeField(user, dialog, 'Overlap Tokens', 'spinbutton');
    const enabled = expectLabelledControl(dialog, 'switch', 'Enabled');
    expect(enabled).toBeChecked();
    expect(
      dialog.queryByRole('textbox', { name: 'Embedding Endpoint URL' }),
    ).not.toBeInTheDocument();

    await selectOption(user, dialog, 'Indexing Mode', 'Hybrid (BM25 + Vector)');
    await expectNativeField(user, dialog, 'Embedding Endpoint URL');
    await expectNativeField(user, dialog, 'Embedding Model');
    await expectNativeField(user, dialog, 'Dimensions', 'spinbutton');
    await expectNativeField(user, dialog, 'API Key (optional)', 'password');
    expectLabelledControl(dialog, 'switch', 'Allow local loopback');
  });

  it.each([
    { sourceKind: 's3_bucket' as const, target: 'Bucket', reference: 'Prefix' },
    {
      sourceKind: 'oci_repository_tag' as const,
      target: 'Repository',
      reference: 'Tag / Reference',
    },
  ])(
    'links projection labels for $sourceKind and the conditional overlay branch',
    async ({ sourceKind, target, reference }) => {
      const user = userEvent.setup();
      function Projection() {
        const [mode, setMode] = useState<'read_only' | 'cow_branch_overlay'>('read_only');
        return (
          <ProjectionMountDialog
            open
            onOpenChange={vi.fn()}
            locale="en"
            sourceKind={sourceKind}
            busy={false}
            projectionId="proj"
            onProjectionIdChange={vi.fn()}
            targetName="source"
            onTargetNameChange={vi.fn()}
            prefixOrRef=""
            onPrefixOrRefChange={vi.fn()}
            exportPath="/export"
            onExportPathChange={vi.fn()}
            modeKind={mode}
            onModeKindChange={setMode}
            branchId=""
            onBranchIdChange={vi.fn()}
            onSubmit={vi.fn()}
          />
        );
      }
      render(<Projection />);
      const dialog = within(screen.getByRole('dialog'));
      for (const name of ['Projection ID', target, reference, 'Export Path']) {
        await expectNativeField(user, dialog, name);
      }
      expect(dialog.queryByRole('textbox', { name: 'Overlay Branch' })).not.toBeInTheDocument();
      await selectOption(user, dialog, 'Mode', 'CowBranchOverlay (Read/Write)');
      await expectNativeField(user, dialog, 'Overlay Branch');
    },
  );

  it('associates all schedule fields and preserves required, minimum and save behavior', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const onOpenChange = vi.fn();
    const saveSchedule = vi.mocked(adminApi.saveBackupSchedule);
    saveSchedule.mockImplementation(async (schedule) => schedule);
    render(
      <NotificationProvider>
        <ScheduleCreateSheet open csrfToken="csrf" onOpenChange={onOpenChange} onSaved={onSaved} />
      </NotificationProvider>,
    );
    const dialog = within(screen.getByRole('dialog'));
    const id = await expectNativeField(user, dialog, 'Schedule ID');
    const dataset = await expectNativeField(user, dialog, 'Dataset');
    const interval = await expectNativeField(user, dialog, 'Interval (s)', 'spinbutton');
    const keepLast = await expectNativeField(user, dialog, 'Keep Last', 'spinbutton');
    const maxAge = await expectNativeField(user, dialog, 'Max Age (s)', 'spinbutton');
    expectUniqueFieldIds([id, dataset, interval, keepLast, maxAge]);
    expect(id).toBeRequired();
    expect(dataset).toBeRequired();
    expect(interval).toHaveValue(3600);
    expect(keepLast).toHaveValue(24);
    expect(maxAge).toHaveValue(604800);

    const submit = dialog.getByRole('button', { name: 'Save Schedule' });
    await user.click(submit);
    expect(saveSchedule).not.toHaveBeenCalled();
    await user.type(id, ' hourly ');
    await user.type(dataset, ' docs ');
    for (const [field, minimum] of [
      [interval, 60],
      [keepLast, 1],
      [maxAge, 60],
    ] as const) {
      expect(field).toHaveAttribute('min', String(minimum));
      await user.clear(field);
      await user.type(field, String(minimum - 1));
      expect(field).toBeInvalid();
      await user.click(submit);
      expect(saveSchedule).not.toHaveBeenCalled();
      await user.clear(field);
      await user.type(field, String(minimum));
      expect(field).toBeValid();
    }
    await user.click(submit);
    expect(saveSchedule).toHaveBeenCalledExactlyOnceWith(
      {
        schedule_id: 'hourly',
        dataset: 'docs',
        interval_secs: 60,
        keep_last: 1,
        max_age_secs: 60,
        enabled: true,
      },
      'csrf',
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    expect(onOpenChange).toHaveBeenCalledWith(false);
  });

  it('associates lifecycle inputs and the action trigger while retaining rule validation and save', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const savePolicy = vi.mocked(adminApi.saveIlmPolicy);
    savePolicy.mockImplementation(async (policy) => policy);
    render(
      <NotificationProvider>
        <IlmPolicyCard ilmPolicies={[]} csrfToken="csrf" onSaved={onSaved} />
      </NotificationProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Add ILM Policy' }));
    const dialog = within(screen.getByRole('dialog'));
    const id = await expectNativeField(user, dialog, 'Policy ID');
    const dataset = await expectNativeField(user, dialog, 'Dataset / Bucket');
    const prefix = await expectNativeField(user, dialog, 'Prefix');
    const days = await expectNativeField(user, dialog, 'After Days', 'spinbutton');
    const action = expectLabelledControl(dialog, 'combobox', 'Action');
    expectUniqueFieldIds([id, dataset, prefix, days, action]);
    const actionLabel = dialog.getByText('Action', { selector: 'label' });
    expect((actionLabel as HTMLLabelElement).control).toBe(action);
    expect(dialog.getByLabelText('Action')).toBe(action);
    expect(id).toBeRequired();
    expect(dataset).toBeRequired();
    expect(prefix).not.toBeRequired();
    expect(prefix).toHaveValue('logs/');
    expect(days).toHaveValue(30);
    expect(action).toHaveTextContent('TransitionCold');

    const submit = dialog.getByRole('button', { name: 'Save Policy' });
    await user.click(submit);
    expect(savePolicy).not.toHaveBeenCalled();
    await user.type(id, ' cold ');
    await user.type(dataset, ' logs ');
    await user.clear(prefix);
    expect(days).toHaveAttribute('min', '1');
    await user.clear(days);
    await user.type(days, '0');
    expect(days).toBeInvalid();
    await user.click(submit);
    expect(savePolicy).not.toHaveBeenCalled();
    await user.clear(days);
    await user.type(days, '1');
    expect(days).toBeValid();
    // Clicking a label for a Radix select activates the trigger and opens its options.
    await user.click(actionLabel);
    expect(action).toHaveAttribute('aria-expanded', 'true');
    expect(action).toHaveFocus();
    fireEvent.click(await screen.findByRole('option', { name: 'Expire' }));
    expect(action).toHaveTextContent('Expire');

    await user.click(submit);
    expect(savePolicy).toHaveBeenCalledExactlyOnceWith(
      {
        policy_id: 'cold',
        dataset: 'logs',
        updated_at_ms: expect.any(Number),
        rules: [
          {
            id: 'cold-rule-1',
            prefix: '',
            enabled: true,
            action: { action: 'expire', after_days: 1 },
          },
        ],
      },
      'csrf',
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('associates all quota fields and preserves minimums and submitted quota units', async () => {
    const user = userEvent.setup();
    const onSaved = vi.fn().mockResolvedValue(undefined);
    const saveQuota = vi.mocked(adminApi.saveQuota);
    saveQuota.mockImplementation(async (quota) => quota);
    render(
      <NotificationProvider>
        <TenantQuotaCard quotas={[]} csrfToken="csrf" onSaved={onSaved} />
      </NotificationProvider>,
    );
    await user.click(screen.getByRole('button', { name: 'Set Quota' }));
    const dialog = within(screen.getByRole('dialog'));
    const tenant = await expectNativeField(user, dialog, 'Tenant ID');
    const soft = await expectNativeField(user, dialog, 'Soft Limit (GiB)', 'spinbutton');
    const hard = await expectNativeField(user, dialog, 'Hard Limit (GiB)', 'spinbutton');
    const iops = await expectNativeField(user, dialog, 'Max IOPS', 'spinbutton');
    const bandwidth = await expectNativeField(user, dialog, 'Max BW (MB/s)', 'spinbutton');
    expectUniqueFieldIds([tenant, soft, hard, iops, bandwidth]);
    expect(tenant).toBeRequired();
    expect(soft).toHaveValue(50);
    expect(hard).toHaveValue(100);
    expect(iops).toHaveValue(10000);
    expect(bandwidth).toHaveValue(500);

    const submit = dialog.getByRole('button', { name: 'Save Quota' });
    await user.click(submit);
    expect(saveQuota).not.toHaveBeenCalled();
    await user.type(tenant, ' acme ');
    for (const [field, validValue] of [
      [soft, '2'],
      [hard, '3'],
      [iops, '0'],
      [bandwidth, '4'],
    ] as const) {
      expect(field).toHaveAttribute('min', '0');
      await user.clear(field);
      await user.type(field, '-1');
      expect(field).toBeInvalid();
      await user.click(submit);
      expect(saveQuota).not.toHaveBeenCalled();
      await user.clear(field);
      await user.type(field, validValue);
      expect(field).toBeValid();
    }

    await user.click(submit);
    expect(saveQuota).toHaveBeenCalledExactlyOnceWith(
      {
        tenant_id: 'acme',
        soft_bytes: 2 * 1024 ** 3,
        hard_bytes: 3 * 1024 ** 3,
        max_iops: 0,
        max_bandwidth_bps: 4 * 1000 ** 2,
        warn_at_pct: 80,
      },
      'csrf',
    );
    await waitFor(() => expect(onSaved).toHaveBeenCalledOnce());
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('labels webhook controls and links the Event Filter label to the input, not a shortcut button', async () => {
    const user = userEvent.setup();
    render(
      <CreateSheet open onOpenChange={vi.fn()} saving={false} locale="en" onSubmit={vi.fn()} />,
    );
    const dialog = within(screen.getByRole('dialog'));
    for (const name of ['Webhook ID', 'Display Name', 'Destination URL']) {
      await expectNativeField(user, dialog, name);
    }
    await selectOption(user, dialog, 'Provider Preset', 'Slack');
    const filter = within(dialog.getByRole('group', { name: 'Event Filter' }));
    const input = await expectNativeField(user, filter, 'Event Filter');
    await user.click(filter.getByRole('button', { name: 'table.item.*' }));
    expect(input).toHaveValue('object.created, object.deleted, table.item.*');
    await expectNativeField(user, dialog, 'Dedup (secs)', 'spinbutton');
    await expectNativeField(user, dialog, 'HMAC Secret', 'password');
    const enabled = expectLabelledControl(dialog, 'switch', 'Enabled');
    await user.click(enabled);
    expect(enabled).not.toBeChecked();
  });
});
