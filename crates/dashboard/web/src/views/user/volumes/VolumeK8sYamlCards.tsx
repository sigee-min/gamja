import { Copy } from 'lucide-react';
import { useToast } from '@/components/shared/notifications';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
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
  const { toast } = useToast();
  const { copy } = useCopyToClipboard();
  const storageClassYaml = buildVolumeStorageClassYaml(volume);
  const pvcYaml = buildVolumePvcYaml(volume);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>{t('volumes.sc_yaml')}</CardTitle>
          {storageClassYaml !== null && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                void copy(storageClassYaml, {
                  onSuccess: () => toast(t('volumes.sc_copied')),
                })
              }
              icon={Copy}
            >
              {t('user.copy')}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {storageClassYaml !== null ? (
            <pre className="overflow-x-auto rounded-lg border border-line bg-bg p-3 font-code text-xs text-ink">
              {storageClassYaml}
            </pre>
          ) : (
            <p className="text-sm text-ink3">
              {t('volumes.no_storage_class', 'This volume explicitly has no StorageClass.')}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('volumes.pvc_yaml')}</CardTitle>
          {pvcYaml !== null && (
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                void copy(pvcYaml, { onSuccess: () => toast(t('volumes.pvc_copied')) })
              }
              icon={Copy}
            >
              {t('user.copy')}
            </Button>
          )}
        </CardHeader>
        <CardContent>
          {pvcYaml !== null ? (
            <pre className="overflow-x-auto rounded-lg border border-line bg-bg p-3 font-code text-xs text-ink">
              {pvcYaml}
            </pre>
          ) : (
            <p role="alert" className="text-sm text-bad">
              {t(
                'volumes.pvc_capacity_unrepresentable',
                'The reported capacity cannot be represented exactly within the supported storage quantity range. PVC YAML is unavailable.',
              )}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
