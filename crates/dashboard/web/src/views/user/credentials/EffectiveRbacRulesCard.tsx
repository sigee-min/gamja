import * as React from 'react';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import type { ViewerRule } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface EffectiveRbacRulesCardProps {
  rules: ViewerRule[];
}

export function EffectiveRbacRulesCard({ rules }: EffectiveRbacRulesCardProps) {
  const [rulePage, setRulePage] = React.useState(1);
  const [rulePageSize, setRulePageSize] = React.useState(5);

  if (rules.length === 0) return null;

  const pagedRules = paginateSlice(rules, rulePage, rulePageSize);

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>{t('credentials.rbac_rules', { count: rules.length })}</CardTitle>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('credentials.col_resource')}</TableHead>
            <TableHead>{t('common.action')}</TableHead>
            <TableHead>{t('credentials.col_object')}</TableHead>
            <TableHead>{t('credentials.col_effect')}</TableHead>
            <TableHead>{t('credentials.col_source')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pagedRules.rows.map((rule, idx) => (
            <TableRow key={`${rule.resource}-${rule.action}-${rule.object}-${idx}`}>
              <TableCell className="font-code text-sm">{rule.resource}</TableCell>
              <TableCell className="font-code text-sm">{rule.action}</TableCell>
              <TableCell className="font-code text-sm">{rule.object}</TableCell>
              <TableCell className="font-code text-sm uppercase">{rule.effect}</TableCell>
              <TableCell className="font-code text-sm text-ink3">
                {rule.source || '-'}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <PaginationBar
        total={rules.length}
        page={pagedRules.window.page}
        pageSize={rulePageSize}
        onPageChange={setRulePage}
        onPageSizeChange={setRulePageSize}
        ariaLabel={t('credentials.rules_pagination')}
      />
    </Card>
  );
}
