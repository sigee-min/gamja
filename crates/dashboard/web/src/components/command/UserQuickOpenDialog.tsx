import {
  pageLabel,
  pageSearchValue,
  USER_PAGES,
  type UserPage,
} from '@/components/layout/consoleNav';
import { CommandDialog, CommandEntry, CommandGroup } from '@/components/ui/command';
import { t } from '@/lib/i18n';
import type { ShareInfo, TableOverviewView, UserVolume } from '@/lib/types';

export interface UserQuickOpenDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  userTables?: TableOverviewView[];
  buckets: string[];
  shares: ShareInfo[];
  repos: string[];
  volumes?: UserVolume[];
  onSelectNav: (page: UserPage) => void;
  onSelectUserTable?: (tableName: string) => void;
  onSelectBucket: (bucket: string) => void;
  onSelectShare: (shareId: string) => void;
  onSelectRepo: (repo: string) => void;
  onSelectVolume?: (volumeId: string) => void;
}

export function UserQuickOpenDialog({
  open,
  onOpenChange,
  userTables = [],
  buckets,
  shares,
  repos,
  volumes = [],
  onSelectNav,
  onSelectUserTable,
  onSelectBucket,
  onSelectShare,
  onSelectRepo,
  onSelectVolume,
}: UserQuickOpenDialogProps) {
  const runAndClose = (fn: () => void) => () => {
    onOpenChange(false);
    fn();
  };

  return (
    <CommandDialog open={open} onOpenChange={onOpenChange}>
      <CommandGroup heading={t('quick_open.group_pages')}>
        {USER_PAGES.map((page) => (
          <CommandEntry
            key={page.id}
            value={pageSearchValue('user', page)}
            name={pageLabel(page)}
            onSelect={runAndClose(() => onSelectNav(page.id))}
          />
        ))}
      </CommandGroup>
      {buckets.length > 0 && (
        <CommandGroup heading={t('quick_open.group_buckets')}>
          {buckets.map((bucket) => (
            <CommandEntry
              key={bucket}
              value={`bucket s3 ${bucket}`}
              name={bucket}
              code
              hint="S3"
              onSelect={runAndClose(() => onSelectBucket(bucket))}
            />
          ))}
        </CommandGroup>
      )}
      {shares.length > 0 && (
        <CommandGroup heading={t('quick_open.group_shares')}>
          {shares.map((share) => (
            <CommandEntry
              key={share.id}
              value={`share file nfs webdav ${share.name} ${share.id}`}
              name={share.name}
              hint="NFS"
              onSelect={runAndClose(() => onSelectShare(share.id))}
            />
          ))}
        </CommandGroup>
      )}
      {repos.length > 0 && (
        <CommandGroup heading={t('quick_open.group_repos')}>
          {repos.map((repo) => (
            <CommandEntry
              key={repo}
              value={`oci registry repo ${repo}`}
              name={repo}
              code
              hint="OCI"
              onSelect={runAndClose(() => onSelectRepo(repo))}
            />
          ))}
        </CommandGroup>
      )}
      {userTables.length > 0 && onSelectUserTable && (
        <CommandGroup heading={t('quick_open.group_user_tables')}>
          {userTables.map((table) => (
            <CommandEntry
              key={table.name}
              value={`user table vector ${table.name}`}
              name={table.name}
              code
              hint={t('quick_open.tag_table')}
              onSelect={runAndClose(() => onSelectUserTable(table.name))}
            />
          ))}
        </CommandGroup>
      )}
      {volumes.length > 0 && onSelectVolume && (
        <CommandGroup heading={t('quick_open.group_volumes')}>
          {volumes.map((volume) => (
            <CommandEntry
              key={volume.id}
              value={`volume csi pvc ${volume.id} ${volume.pvc_name ?? ''}`}
              name={volume.pvc_name || volume.id}
              code
              hint="CSI"
              onSelect={runAndClose(() => onSelectVolume(volume.id))}
            />
          ))}
        </CommandGroup>
      )}
    </CommandDialog>
  );
}
