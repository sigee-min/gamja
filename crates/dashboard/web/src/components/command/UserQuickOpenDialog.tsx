import { Database, Disc, FolderOpen, HardDrive, Package } from 'lucide-react';
import * as React from 'react';
import {
  pageLabel,
  pageSearchValue,
  USER_PAGES,
  type UserPage,
} from '@/components/layout/consoleNav';
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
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
  const runAndClose = React.useCallback(
    (fn: () => void) => {
      onOpenChange(false);
      fn();
    },
    [onOpenChange],
  );

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg overflow-hidden p-0 [&>button]:hidden">
        <DialogTitle className="sr-only">{t('quick_open.title')}</DialogTitle>
        <Command className="border-0">
          <CommandInput placeholder={t('quick_open.placeholder')} />
          <CommandList>
            <CommandEmpty>{t('quick_open.empty')}</CommandEmpty>

            <CommandGroup heading={t('quick_open.group_user_space')}>
              {USER_PAGES.map((page) => {
                const Icon = page.icon;
                return (
                  <CommandItem
                    key={`user-${page.id}`}
                    value={pageSearchValue('user', page)}
                    onSelect={() => runAndClose(() => onSelectNav(page.id))}
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="h-3.5 w-3.5 text-ink3" />
                      <span>{pageLabel(page)}</span>
                    </span>
                    <span className="font-code text-xs text-ink3">{t('space.user_short')}</span>
                  </CommandItem>
                );
              })}
            </CommandGroup>

            {buckets.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_buckets')}>
                  {buckets.map((bucket) => (
                    <CommandItem
                      key={bucket}
                      value={`bucket s3 ${bucket}`}
                      onSelect={() => runAndClose(() => onSelectBucket(bucket))}
                    >
                      <span className="flex items-center gap-2">
                        <HardDrive className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{bucket}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">S3</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {shares.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_shares')}>
                  {shares.map((share) => (
                    <CommandItem
                      key={share.id}
                      value={`share file nfs webdav ${share.name} ${share.id}`}
                      onSelect={() => runAndClose(() => onSelectShare(share.id))}
                    >
                      <span className="flex items-center gap-2">
                        <FolderOpen className="h-3.5 w-3.5 text-ink3" />
                        <span>{share.name}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">NFS</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {repos.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_repos')}>
                  {repos.map((repo) => (
                    <CommandItem
                      key={repo}
                      value={`oci registry repo ${repo}`}
                      onSelect={() => runAndClose(() => onSelectRepo(repo))}
                    >
                      <span className="flex items-center gap-2">
                        <Package className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{repo}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">OCI</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {userTables.length > 0 && onSelectUserTable && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_user_tables')}>
                  {userTables.map((tbl) => (
                    <CommandItem
                      key={`utbl-${tbl.name}`}
                      value={`user table vector ${tbl.name}`}
                      onSelect={() => runAndClose(() => onSelectUserTable(tbl.name))}
                    >
                      <span className="flex items-center gap-2">
                        <Database className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{tbl.name}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">
                        {t('quick_open.tag_table')}
                      </span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {volumes.length > 0 && onSelectVolume && (
              <>
                <CommandSeparator />
                <CommandGroup heading={t('quick_open.group_volumes')}>
                  {volumes.map((vol) => (
                    <CommandItem
                      key={`vol-${vol.id}`}
                      value={`volume csi pvc ${vol.id} ${vol.pvc_name ?? ''}`}
                      onSelect={() => runAndClose(() => onSelectVolume(vol.id))}
                    >
                      <span className="flex items-center gap-2">
                        <Disc className="h-3.5 w-3.5 text-ink3" />
                        <span className="font-code">{vol.pvc_name || vol.id}</span>
                      </span>
                      <span className="font-code text-xs text-ink3">CSI</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
