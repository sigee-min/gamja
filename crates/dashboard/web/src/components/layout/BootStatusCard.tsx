import { RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { brandAsset } from '@/lib/brandAssets';

export function BootStatusCard({ title, onRetry }: { title: string; onRetry?: () => void }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas p-6 text-ink">
      <Card className="w-full max-w-sm">
        <CardContent className="flex flex-col items-center gap-4 p-8 text-center">
          <img src={brandAsset('mark.svg')} alt="Gamja" className="h-8 w-8" />
          <div className="text-sm font-semibold">{title}</div>
          {onRetry && (
            <Button variant="primary" size="md" onClick={onRetry} icon={RefreshCw}>
              Try again
            </Button>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
