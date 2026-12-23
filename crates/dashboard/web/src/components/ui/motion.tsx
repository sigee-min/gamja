import * as React from 'react';
import { createPortal } from 'react-dom';
import { type FeatureBundle, type HTMLMotionProps, LazyMotion, m, MotionConfig } from 'motion/react';
import { cn } from '@/lib/utils';

type Features = typeof import('./features');

/*
 * All movement of both consoles.
 * - Until the feature chunk is there, and with reduced motion, nothing moves: things simply appear.
 * - What opens is the real element; it has focus while it still moves.
 * - What closes is gone at once for focus, clicks and screen readers. Only its picture leaves:
 *   an inert copy without behavior.
 */

const REST = { opacity: 1, transform: 'none' };
const EASE = 'easeOut' as const;
const STATE_SECONDS = 0.16;
const SHEET_SECONDS = 0.22;

type Look = typeof REST;

export type Move =
  | 'scrim'
  | 'sheetScrim'
  | 'right'
  | 'left'
  | 'dialog'
  | 'popup'
  | 'tooltip'
  | 'suggestion'
  | 'notification';

/** Where a surface comes from and goes to. With `many`, some can leave while others come. */
const MOVES: Record<Move, { away: Partial<Look>; seconds?: number; many?: boolean }> = {
  scrim: { away: { opacity: 0 } },
  sheetScrim: { away: { opacity: 0 }, seconds: SHEET_SECONDS },
  right: { away: { transform: 'translateX(100%)' }, seconds: SHEET_SECONDS },
  left: { away: { transform: 'translateX(-100%)' }, seconds: SHEET_SECONDS },
  dialog: { away: { opacity: 0, transform: 'translateY(8px)' } },
  popup: { away: { opacity: 0, transform: 'translateY(-4px)' } },
  tooltip: { away: { opacity: 0 } },
  suggestion: { away: { opacity: 0 }, many: true },
  notification: { away: { opacity: 0, transform: 'translateX(16px)' }, many: true },
};

const transitionOf = (move: Move) => ({ ease: EASE, duration: MOVES[move].seconds ?? STATE_SECONDS });

interface Picture {
  id: number;
  move: Move;
  /** Stands where the original stood, so whatever opens later is above it. */
  host: HTMLElement;
  copy: HTMLElement;
  /** Scroll offsets, which a copy does not take over. */
  scrolled: [copy: Element, left: number, top: number][];
  look: Look;
  box: {
    left: number;
    top: number;
    width: number;
    height: number;
    zIndex: string;
    overflow: 'clip' | 'visible';
  };
}

let lastId = 0;

function lookOf(node: Element) {
  const { opacity, transform } = getComputedStyle(node);
  const { e: x, f: y } = new DOMMatrixReadOnly(transform);
  return { x, y, look: { opacity: Number(opacity), transform: `translate(${x}px, ${y}px)` } };
}

/** Null for what its scrolling list shows only in part. */
function takePicture(node: HTMLElement, move: Move): Picture | null {
  const { x, y, look } = lookOf(node);
  const { left, top, width, height } = node.getBoundingClientRect();
  const frame = node.parentElement!;
  const clipped = frame !== document.body && getComputedStyle(frame).overflowY !== 'visible';
  if (clipped) {
    const edge = frame.getBoundingClientRect();
    if (top - y < edge.top - 1 || top - y + height > edge.bottom + 1) return null;
  }
  const copy = node.cloneNode(true) as HTMLElement;
  const scrolled: Picture['scrolled'] = [];
  const copies = [copy, ...copy.querySelectorAll('*')];
  [node, ...node.querySelectorAll('*')].forEach((original, index) => {
    const twin = copies[index]!;
    // A second `id` or radio group `name` would act on the page.
    twin.removeAttribute('id');
    twin.removeAttribute('name');
    const { scrollLeft, scrollTop } = original;
    if (scrollLeft || scrollTop) scrolled.push([twin, scrollLeft, scrollTop]);
  });
  copy.removeAttribute('role');
  Object.assign(copy.style, {
    position: 'relative',
    inset: 'auto',
    margin: '0',
    width: '100%',
    height: '100%',
    maxWidth: 'none',
    maxHeight: 'none',
    translate: 'none',
    transform: 'none',
    opacity: '1',
  });

  let outermost: Element = node;
  let zIndex = 'auto';
  for (let above: Element | null = node; above && above !== document.body; above = above.parentElement) {
    outermost = above;
    const own = getComputedStyle(above).zIndex;
    if (own !== 'auto') zIndex = own;
  }
  const host = document.createElement('div');
  outermost.after(host);

  return {
    id: ++lastId,
    move,
    host,
    copy,
    scrolled,
    look,
    box: {
      left: left - x,
      top: top - y,
      width,
      height,
      zIndex,
      overflow: clipped ? 'clip' : 'visible',
    },
  };
}

/** The leaving pictures of a console; exists as soon as things can move. */
class Stage {
  pictures: readonly Picture[] = [];
  /** Originals of this commit: what lies inside them is in their picture already. */
  private taken: Element[] = [];

  /** Until the next frame, what comes and goes only changes its place for the new window size. */
  private resized = false;

  constructor(
    private readonly show: (pictures: readonly Picture[]) => void,
    private readonly animate: Features['animate'],
  ) {}

  /** From where it stood to where it stands now. */
  slide(node: Element, fromY: number) {
    this.animate(
      node,
      { transform: [`translateY(${fromY}px)`, 'translateY(0)'] },
      { duration: STATE_SECONDS, ease: EASE },
    );
  }

  readonly resize = () => {
    this.resized = true;
    requestAnimationFrame(() => (this.resized = false));
  };

  canMove() {
    return !this.resized && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  /** Where an opening surface starts: on the way of one of its kind that is still leaving. */
  start(move: Move): { initial: Look; takesOver?: Picture } {
    const { away, many } = MOVES[move];
    const takesOver = many
      ? undefined
      : this.pictures.filter((picture) => picture.move === move).at(-1);
    const node = takesOver?.host.firstElementChild;
    return node ? { initial: lookOf(node).look, takesOver } : { initial: { ...REST, ...away } };
  }

  leave(node: HTMLElement, move: Move) {
    if (!this.canMove() || this.taken.some((outer) => outer.contains(node))) return;
    if (this.taken.push(node) === 1) queueMicrotask(() => (this.taken = []));
    const picture = takePicture(node, move);
    if (!picture) return;
    this.pictures = [...this.pictures, picture];
    this.show(this.pictures);
  }

  remove(picture: Picture) {
    picture.host.remove();
    this.pictures = this.pictures.filter((other) => other !== picture);
    this.show(this.pictures);
  }
}

const StageContext = React.createContext<Stage | null>(null);

/** `m` components stand still without features. */
const NO_FEATURES = {} as FeatureBundle;

/** The one motion setup of a console, around its root. */
export function MotionRoot({ children }: { children: React.ReactNode }) {
  const [features, setFeatures] = React.useState<Features>();
  const [pictures, setPictures] = React.useState<readonly Picture[]>([]);
  const stage = React.useMemo(() => (features ? new Stage(setPictures, features.animate) : null), [features]);

  React.useEffect(() => {
    // The chunk waits for the first content on the screen.
    const paints = new PerformanceObserver((list) => {
      if (!list.getEntriesByName('first-contentful-paint').length) return;
      paints.disconnect();
      import('./features').then(
        setFeatures,
        () => {}, // Nothing moves; everything works.
      );
    });
    paints.observe({ type: 'paint', buffered: true });
    return () => paints.disconnect();
  }, []);

  React.useEffect(() => {
    if (!stage) return undefined;
    window.addEventListener('resize', stage.resize);
    return () => window.removeEventListener('resize', stage.resize);
  }, [stage]);

  return (
    <MotionConfig reducedMotion="user">
      <LazyMotion strict features={features?.default ?? NO_FEATURES}>
        <StageContext value={stage}>{children}</StageContext>
        {pictures.map((picture) =>
          createPortal(
            <m.div
              ref={(node) => {
                if (!node) return;
                node.append(picture.copy);
                picture.scrolled.forEach(([copy, left, top]) => copy.scrollTo(left, top));
              }}
              inert
              aria-hidden
              className="pointer-events-none fixed"
              style={picture.box}
              initial={picture.look}
              animate={MOVES[picture.move].away}
              transition={transitionOf(picture.move)}
              onAnimationComplete={() => stage?.remove(picture)}
            />,
            picture.host,
            picture.id,
          ),
        )}
      </LazyMotion>
    </MotionConfig>
  );
}

export interface SurfaceProps extends HTMLMotionProps<'div'> {
  move: Move;
  /** Already there when its surroundings appear. */
  still?: boolean;
  /** Asked when it goes; without a picture it only gives its place to something else. */
  leaves?: () => boolean;
}

/** A box that comes and goes; also the child of a Radix part with `asChild`. */
export const Surface = React.forwardRef<HTMLDivElement, SurfaceProps>(
  ({ move, still = false, leaves, ...props }, ref) => {
    const stage = React.useContext(StageContext);
    const nodeRef = React.useRef<HTMLDivElement>(null);
    React.useImperativeHandle(ref, () => nodeRef.current!, []);
    // Decided once: features that arrive later must not replay the opening.
    const [opening] = React.useState(() => (!still && stage?.canMove() ? stage.start(move) : null));
    const stageRef = React.useRef(stage);
    const leavesRef = React.useRef(leaves);
    React.useLayoutEffect(() => {
      stageRef.current = stage;
      leavesRef.current = leaves;
    }, [stage, leaves]);
    React.useLayoutEffect(() => {
      const node = nodeRef.current!;
      // Radix also renders the options of a closed Select, outside the document.
      if (!node.isConnected) return undefined;
      if (opening?.takesOver) stageRef.current?.remove(opening.takesOver);
      return () => {
        if (leavesRef.current?.() ?? true) stageRef.current?.leave(node, move);
      };
    }, [move, opening]);
    return (
      <m.div
        ref={nodeRef}
        initial={opening ? opening.initial : false}
        animate={REST}
        transition={transitionOf(move)}
        {...props}
      />
    );
  },
);
Surface.displayName = 'Surface';

/** A list that stands on its lower edge: when entries come or go, the others slide to their new place. */
export const SlidingList = React.forwardRef<HTMLDivElement, React.ComponentPropsWithoutRef<'div'>>(
  (props, ref) => {
    const stage = React.useContext(StageContext);
    const nodeRef = React.useRef<HTMLDivElement>(null);
    const heightsRef = React.useRef(new Map<Element, number>());
    React.useImperativeHandle(ref, () => nodeRef.current!, []);
    React.useLayoutEffect(() => {
      const list = nodeRef.current!;
      const before = heightsRef.current;
      heightsRef.current = new Map(
        [...list.children].map((node) => [node, list.scrollHeight - (node as HTMLElement).offsetTop]),
      );
      if (!stage?.canMove()) return;
      for (const [node, height] of heightsRef.current) {
        const last = before.get(node);
        if (last !== undefined && last !== height) stage.slide(node, height - last);
      }
    });
    return <div ref={nodeRef} {...props} />;
  },
);
SlidingList.displayName = 'SlidingList';

/** A list that has just become longer: it grows from the height `from` to its own. */
export const GrowingList = React.forwardRef<
  HTMLUListElement,
  HTMLMotionProps<'ul'> & { from: number | undefined }
>(({ from, className, ...props }, ref) => {
  const stage = React.useContext(StageContext);
  const [initial] = React.useState(
    () => from !== undefined && !!stage?.canMove() && { height: from },
  );
  return (
    <m.ul
      ref={ref}
      className={cn(initial && 'overflow-clip', className)}
      initial={initial}
      animate={{ height: 'auto' }}
      transition={{ duration: STATE_SECONDS, ease: EASE }}
      {...props}
    />
  );
});
GrowingList.displayName = 'GrowingList';

const MarkerContext = React.createContext<React.RefObject<DOMRect | null> | null>(null);

/** One set of entries with one marker. */
export function MarkerGroup({ children }: { children: React.ReactNode }) {
  const lastRef = React.useRef<DOMRect | null>(null);
  return <MarkerContext value={lastRef}>{children}</MarkerContext>;
}

/** Marks the current entry, inside it. When another entry takes over, it moves there from the last. */
export function Marker({ className }: { className: string }) {
  const stage = React.useContext(StageContext);
  const lastRef = React.useContext(MarkerContext);
  const nodeRef = React.useRef<HTMLSpanElement>(null);
  const [from, setFrom] = React.useState<string>();
  React.useLayoutEffect(() => {
    const last = lastRef?.current;
    const now = nodeRef.current!.getBoundingClientRect();
    if (last?.width && now.width && stage?.canMove()) {
      setFrom(
        `translate(${last.left - now.left}px, ${last.top - now.top}px) scaleX(${last.width / now.width})`,
      );
    }
    return () => {
      if (!lastRef) return;
      lastRef.current = nodeRef.current?.getBoundingClientRect() ?? null;
      // Only the marker of the same commit goes on from here.
      queueMicrotask(() => (lastRef.current = null));
    };
    // The way is measured once, when the entry becomes the current one.
  }, []);
  return (
    <m.span
      key={from}
      ref={nodeRef}
      aria-hidden
      className={className}
      initial={from ? { transform: from } : false}
      animate={{ transform: 'translate(0px, 0px) scaleX(1)' }}
      transition={{ duration: STATE_SECONDS, ease: EASE }}
    />
  );
}
