import type { Locale } from '@/lib/types';
import { ProjectionMountDialog } from './ProjectionMountDialog';
import { ProjectionStatusCard } from './ProjectionStatusCard';
import {
  formatProjectionSource,
  useProjectionMount,
  type ProjectionMountTarget,
} from './useProjectionMount';

export { formatProjectionSource, type ProjectionMountTarget };

export interface ProjectionMountSectionProps {
  csrfToken: string;
  locale: Locale;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  defaultTarget?: ProjectionMountTarget | null;
  mountOpen: boolean;
  onMountOpenChange: (open: boolean) => void;
  /** Adds a Mount button for `defaultTarget` to the status card header. */
  showMountAction?: boolean;
}

export function ProjectionMountSection({
  csrfToken,
  locale,
  sourceKind,
  defaultTarget,
  mountOpen,
  onMountOpenChange,
  showMountAction = false,
}: ProjectionMountSectionProps) {
  const state = useProjectionMount({
    csrfToken,
    sourceKind,
    defaultTarget,
    mountOpen,
    onMountOpenChange,
  });

  return (
    <>
      <ProjectionStatusCard
        locale={locale}
        resource={state.projections}
        endpointHints={state.endpointHints}
        busy={state.busy}
        onUnmount={(id) => void state.handleUnmount(id)}
        onMount={showMountAction ? () => onMountOpenChange(true) : undefined}
      />

      <ProjectionMountDialog
        open={mountOpen}
        onOpenChange={onMountOpenChange}
        locale={locale}
        sourceKind={sourceKind}
        busy={state.busy}
        projectionId={state.projectionId}
        onProjectionIdChange={state.setProjectionId}
        targetName={state.targetName}
        onTargetNameChange={state.setTargetName}
        prefixOrRef={state.prefixOrRef}
        onPrefixOrRefChange={state.setPrefixOrRef}
        exportPath={state.exportPath}
        onExportPathChange={state.setExportPath}
        modeKind={state.modeKind}
        onModeKindChange={state.setModeKind}
        branchId={state.branchId}
        onBranchIdChange={state.setBranchId}
        onSubmit={state.handleMount}
      />
    </>
  );
}
