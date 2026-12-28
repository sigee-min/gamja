import { CommandBlock } from '@/components/shared/CommandBlock';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import type { UserVolume } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface VolumeK8sYamlCardsProps {
  volume: UserVolume;
}

const K8S_BINARY_UNITS = [
  { suffix: 'Pi', factor: 1024n ** 5n },
  { suffix: 'Ti', factor: 1024n ** 4n },
  { suffix: 'Gi', factor: 1024n ** 3n },
  { suffix: 'Mi', factor: 1024n ** 2n },
  { suffix: 'Ki', factor: 1024n },
] as const;

export function formatK8sStorageQuantity(bytes: number): string | null {
  // NativeBlockShard::create_volume and State::decode enforce the contracts::block
  // SECTOR_BYTES (4 KiB) alignment. Every aligned u64 has at most 52 significant
  // bits, so the Console's JSON number preserves it exactly even above 2^53.
  // The CSI capacity validator additionally requires the result to fit in i64.
  if (
    !Number.isInteger(bytes) ||
    bytes <= 0 ||
    bytes >= 2 ** 63 ||
    (!Number.isSafeInteger(bytes) && bytes % (4 * 1024) !== 0)
  ) {
    return null;
  }
  const exactBytes = BigInt(bytes);
  for (const { suffix, factor } of K8S_BINARY_UNITS) {
    if (exactBytes % factor === 0n) {
      return `${exactBytes / factor}${suffix}`;
    }
  }
  return exactBytes.toString();
}

function optionalYamlScalar(
  value: string | null | undefined,
  placeholder: string,
  fieldName: string,
): string {
  const trimmed = value?.trim();
  return trimmed ? trimmed : `${placeholder} # placeholder: ${fieldName} not reported`;
}

function storageClassYamlScalar(value: string | null | undefined): string {
  if (value == null) {
    return 'gamja-block # placeholder: storage_class not reported';
  }
  return value === '' ? '""' : value;
}

export function buildVolumeStorageClassYaml(volume: UserVolume): string | null {
  // An explicitly classless PVC has no corresponding StorageClass to create.
  if (volume.storage_class === '') return null;
  const scName = storageClassYamlScalar(volume.storage_class);
  const tier = optionalYamlScalar(volume.tier, 'hot', 'tier');

  return `apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: ${scName}
provisioner: block.csi.gamja.io
allowVolumeExpansion: true
volumeBindingMode: WaitForFirstConsumer
parameters:
  tier: ${tier}`;
}

export function buildVolumePvcYaml(volume: UserVolume): string | null {
  const pvcName = optionalYamlScalar(volume.pvc_name, volume.id, 'pvc_name');
  const namespace = optionalYamlScalar(volume.namespace, 'default', 'namespace');
  const scName = storageClassYamlScalar(volume.storage_class);

  const reportedVolumeMode = volume.volume_mode?.trim();
  const volumeModeLine = reportedVolumeMode
    ? `  volumeMode: ${reportedVolumeMode}`
    : '  # volumeMode: omitted by volume metadata (Kubernetes defaults to Filesystem)';

  const reportedAccessModes = (volume.access_modes ?? [])
    .map((mode) => mode.trim())
    .filter((mode) => mode.length > 0);
  const accessModesBlock =
    reportedAccessModes.length > 0
      ? reportedAccessModes.map((mode) => `    - ${mode}`).join('\n')
      : '    - ReadWriteOnce # placeholder: access_modes not reported';

  const storageQuantity =
    volume.capacity_bytes == null || volume.capacity_bytes === 0
      ? '10Gi # placeholder: capacity_bytes not reported'
      : formatK8sStorageQuantity(volume.capacity_bytes);
  if (storageQuantity === null) return null;

  return `apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${pvcName}
  namespace: ${namespace}
spec:
${volumeModeLine}
  accessModes:
${accessModesBlock}
  storageClassName: ${scName}
  resources:
    requests:
      storage: ${storageQuantity}`;
}

export function VolumeK8sYamlCards({ volume }: VolumeK8sYamlCardsProps) {
  const storageClassYaml = buildVolumeStorageClassYaml(volume);
  const pvcYaml = buildVolumePvcYaml(volume);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('userView.k8s_title')}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-x-6 gap-y-4 text-sm lg:grid-cols-2">
        {storageClassYaml !== null ? (
          <CommandBlock label={t('volumes.sc_yaml')} text={storageClassYaml} />
        ) : (
          <p className="text-ink2">{t('userView.no_storage_class')}</p>
        )}
        {pvcYaml !== null ? (
          <CommandBlock label={t('volumes.pvc_yaml')} text={pvcYaml} />
        ) : (
          <p role="alert" className="text-bad">{t('userView.pvc_capacity')}</p>
        )}
      </CardContent>
    </Card>
  );
}
