import * as React from 'react';

/** All in px. The stack stands in the lower right corner, `EDGE` away from both sides. */
const EDGE = 16;
const GAP = 12;
const WIDTH = 384;
const MIN_WIDTH = 280;
/** Below this height no card can be read; the stack is one line then. */
const MIN_HEIGHT = 120;
const LINE_HEIGHT = 44;
/** Below this width the stack is always one line. */
const PHONE = 768;

export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

export interface Place {
  right: number;
  bottom: number;
  width: number;
  /** The height it may take. */
  height: number;
  folded: boolean;
  /** What is open leaves no room beside it: it has to end above the one line. */
  reserve: boolean;
}

/**
 * Where the stack covers neither a layer (a dialog, a sheet, the open Pilot) nor a control of a
 * page that does not scroll. It goes beside a layer if a card fits there, and else below it.
 */
export function placeStack(view: Box, layers: Box[], controls: Box[]): Place {
  let right = view.right - EDGE;
  let left = Math.max(view.left + EDGE, right - WIDTH);
  let top = view.top + EDGE;
  const bottom = view.bottom - EDGE;
  let reserve = false;
  const across = (box: Box) => box.left < right + GAP && box.right > left - GAP;
  for (const layer of layers) {
    if (!across(layer)) continue;
    if (right - (layer.right + GAP) >= MIN_WIDTH) {
      left = Math.max(left, layer.right + GAP);
    } else if (layer.right >= right && layer.left - GAP - (view.left + EDGE) >= MIN_WIDTH) {
      right = layer.left - GAP;
      left = Math.max(view.left + EDGE, right - WIDTH);
    } else {
      top = Math.max(top, layer.bottom + GAP);
      reserve = true;
    }
  }
  for (const control of controls.filter(across)) top = Math.max(top, control.bottom + GAP);
  const height = bottom - top;
  return {
    right: view.right - right,
    bottom: view.bottom - bottom,
    width: right - left,
    height,
    folded: view.right - view.left < PHONE || height < MIN_HEIGHT,
    reserve,
  };
}

const LAYERS = '[role="dialog"],[role="alertdialog"],[role="menu"],[role="listbox"],.dock-panel';
const CONTROLS = 'main :is(a[href],button,input,select,textarea,[tabindex="0"])';

/** Where a box comes to rest; an opening sheet is still on its way there. */
function restingBox(node: Element): Box {
  const { left, top, right, bottom } = node.getBoundingClientRect();
  const { e: x, f: y } = new DOMMatrixReadOnly(getComputedStyle(node).transform);
  return { left: left - x, top: top - y, right: right - x, bottom: bottom - y };
}

const boxes = (selector: string, stack: Element, boxOf: (node: Element) => Box) =>
  [...document.querySelectorAll(selector)]
    .filter((node) => !stack.contains(node))
    .map(boxOf)
    .filter((box) => box.right > box.left && box.bottom > box.top);

function measure(stack: Element, room: number): Place {
  const { innerWidth, innerHeight, visualViewport } = window;
  // The keyboard of a phone takes away the lower part.
  const view = {
    left: 0,
    top: 0,
    right: document.documentElement.clientWidth || innerWidth,
    bottom: visualViewport ? visualViewport.offsetTop + visualViewport.height : innerHeight,
  };
  const layers = boxes(LAYERS, stack, restingBox);
  // A page that does not scroll by itself cannot bring its controls out from under a card.
  const unscrolled = (node: Element): Box => {
    const { left, top, right, bottom } = node.getBoundingClientRect();
    return { left, top: top + window.scrollY, right, bottom: bottom + window.scrollY };
  };
  const main = document.querySelector('main');
  const short = !main || unscrolled(main).bottom - room <= innerHeight;
  const controls = short && !layers.length ? boxes(CONTROLS, stack, unscrolled) : [];
  return placeStack(view, layers, controls);
}

/** Follows whatever opens, scrolls or changes its size, as long as there is something to show. */
export function usePlacement(active: boolean, open: boolean, stackRef: React.RefObject<HTMLElement | null>) {
  const [place, setPlace] = React.useState<Place | null>(null);
  const roomRef = React.useRef(0);

  React.useLayoutEffect(() => {
    if (!active) {
      setPlace(null);
      return undefined;
    }
    const stack = stackRef.current!;
    let frame = 0;
    const update = () => {
      frame = 0;
      const next = measure(stack, roomRef.current);
      setPlace((last) => (last && JSON.stringify(last) === JSON.stringify(next) ? last : next));
    };
    const soon = () => (frame ||= requestAnimationFrame(update));
    const changes = new MutationObserver(soon);
    changes.observe(document.body, { childList: true, subtree: true });
    document.addEventListener('scroll', soon, { capture: true, passive: true });
    window.addEventListener('resize', soon);
    window.visualViewport?.addEventListener('resize', soon);
    update();
    return () => {
      cancelAnimationFrame(frame);
      changes.disconnect();
      document.removeEventListener('scroll', soon, { capture: true });
      window.removeEventListener('resize', soon);
      window.visualViewport?.removeEventListener('resize', soon);
    };
  }, [active, stackRef]);

  // The page grows by the height of the stack, so that its last rows can be scrolled out from under
  // it. A list that a person has opened covers the page only until they close it.
  React.useLayoutEffect(() => {
    const root = document.documentElement;
    const stack = stackRef.current;
    if (!active || open || !stack) return undefined;
    const sizes = new ResizeObserver(() => {
      roomRef.current = stack.offsetHeight + EDGE;
      root.style.setProperty('--dock-room', `${roomRef.current}px`);
    });
    sizes.observe(stack);
    return () => sizes.disconnect();
  }, [active, open, stackRef]);

  const reserve = Boolean(place?.reserve);
  React.useLayoutEffect(() => {
    if (!active) return undefined;
    const root = document.documentElement;
    root.style.setProperty('--dock-line', reserve ? `${LINE_HEIGHT + EDGE + GAP}px` : '0px');
    return () => {
      roomRef.current = 0;
      root.style.removeProperty('--dock-line');
      root.style.removeProperty('--dock-room');
    };
  }, [active, reserve]);

  return place;
}
