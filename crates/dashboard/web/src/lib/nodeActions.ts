import type { NodeState } from '@/lib/types';

export type NodeStateVerb = 'cordon' | 'uncordon' | 'drain';

/** The changes of state that the console offers for a node, wherever it shows one. */
export function nodeStateVerbs(state: NodeState): readonly NodeStateVerb[] {
  if (state === 'draining') return ['uncordon'];
  return state === 'cordoned' ? ['uncordon', 'drain'] : ['cordon', 'drain'];
}
