import { useState } from 'react';
import { AutoRagPanel } from '@/components/shared/AutoRagPanel';
import { ProjectionMountSection } from '@/components/shared/ProjectionMountSection';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { Locale } from '@/lib/types';
import { t } from '@/lib/i18n';

export function BucketTools({
  csrfToken,
  selectedBucket,
  locale,
  children,
}: {
  csrfToken: string;
  selectedBucket: string;
  locale: Locale;
  children?: React.ReactNode;
}) {
  const [mountOpen, setMountOpen] = useState(false);
  return (
    <Tabs defaultValue="objects">
      <TabsList aria-label={t('buckets.sections', undefined, locale)}>
        <TabsTrigger value="objects">{t('user.objects', undefined, locale)}</TabsTrigger>
        <TabsTrigger value="projections">
          {t('buckets.tab_projections', undefined, locale)}
        </TabsTrigger>
        <TabsTrigger value="autorag">{t('buckets.tab_autorag', undefined, locale)}</TabsTrigger>
      </TabsList>
      <TabsContent value="objects">{children}</TabsContent>
      <TabsContent value="projections">
        <ProjectionMountSection
          csrfToken={csrfToken}
          locale={locale}
          sourceKind="s3_bucket"
          defaultTarget={{ kind: 's3_bucket', bucketOrRepo: selectedBucket, prefixOrRef: '' }}
          mountOpen={mountOpen}
          onMountOpenChange={setMountOpen}
          showMountAction
        />
      </TabsContent>
      <TabsContent value="autorag">
        <AutoRagPanel
          scope="user"
          csrfToken={csrfToken}
          locale={locale}
          defaultBucket={selectedBucket}
          availableBuckets={[selectedBucket]}
        />
      </TabsContent>
    </Tabs>
  );
}
