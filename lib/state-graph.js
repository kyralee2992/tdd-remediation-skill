'use strict';

/**
 * Lightweight, zero-dependency LangGraph-style StateGraph engine.
 *
 * Supports:
 *   - START / END sentinels
 *   - .addNode(name, async (state) => partialStateUpdate)
 *   - .addEdge(fromNode, toNode)
 *   - .addConditionalEdges(fromNode, (state) => branchKey, optionalPathMap)
 *   - .compile() -> { invoke(initialState, { maxSteps, onStep }) }
 */

const START = '__start__';
const END   = '__end__';

class StateGraph {
  constructor() {
    this.nodes = new Map();
    this.edges = new Map();
    this.conditionalEdges = new Map();
  }

  addNode(name, fn) {
    if (!name || name === START || name === END) {
      throw new Error(`Invalid node name "${name}"`);
    }
    if (typeof fn !== 'function') {
      throw new Error(`Node "${name}" handler must be a function`);
    }
    if (this.nodes.has(name)) {
      throw new Error(`Duplicate node "${name}"`);
    }
    this.nodes.set(name, fn);
    return this;
  }

  addEdge(from, to) {
    if (from !== START && !this.nodes.has(from)) {
      throw new Error(`addEdge: unknown source node "${from}"`);
    }
    if (this.edges.has(from) || this.conditionalEdges.has(from)) {
      throw new Error(`Node "${from}" already has an outgoing edge`);
    }
    this.edges.set(from, to);
    return this;
  }

  addConditionalEdges(from, routerFn, pathMap = null) {
    if (from !== START && !this.nodes.has(from)) {
      throw new Error(`addConditionalEdges: unknown source node "${from}"`);
    }
    if (typeof routerFn !== 'function') {
      throw new Error(`addConditionalEdges("${from}"): routerFn must be a function`);
    }
    if (this.edges.has(from) || this.conditionalEdges.has(from)) {
      throw new Error(`Node "${from}" already has an outgoing edge`);
    }
    this.conditionalEdges.set(from, { routerFn, pathMap });
    return this;
  }

  compile() {
    if (!this.edges.has(START) && !this.conditionalEdges.has(START)) {
      throw new Error('StateGraph cannot compile: missing outgoing edge from START');
    }

    // Validate all static targets exist
    for (const [from, to] of this.edges.entries()) {
      if (to !== END && !this.nodes.has(to)) {
        throw new Error(`StateGraph cannot compile: edge "${from}" -> unknown node "${to}"`);
      }
    }
    for (const [from, { pathMap }] of this.conditionalEdges.entries()) {
      if (pathMap && typeof pathMap === 'object') {
        for (const target of Object.values(pathMap)) {
          if (target !== END && !this.nodes.has(target)) {
            throw new Error(`StateGraph cannot compile: conditional edge "${from}" -> unknown node "${target}"`);
          }
        }
      }
    }

    const nodes = new Map(this.nodes);
    const edges = new Map(this.edges);
    const conditionalEdges = new Map(this.conditionalEdges);

    const resolveNext = async (from, state) => {
      if (edges.has(from)) return edges.get(from);
      if (conditionalEdges.has(from)) {
        const { routerFn, pathMap } = conditionalEdges.get(from);
        const key = await routerFn(state);
        const next = pathMap ? pathMap[key] : key;
        if (!next || (next !== END && !nodes.has(next))) {
          throw new Error(`Conditional router at "${from}" resolved to invalid target "${String(next)}" (key: "${String(key)}")`);
        }
        return next;
      }
      throw new Error(`Node "${from}" has no outgoing edge to next node or END`);
    };

    return {
      nodes: [...nodes.keys()],
      async invoke(initialState = {}, { maxSteps = 250, onStep = null } = {}) {
        let state = { ...initialState };
        const trace = [];
        let current = await resolveNext(START, state);
        let steps = 0;

        while (current !== END) {
          steps++;
          if (steps > maxSteps) {
            throw new Error(`StateGraph exceeded maxSteps (${maxSteps}) at node "${current}"`);
          }
          const fn = nodes.get(current);
          const patch = await fn(state);
          if (patch && typeof patch === 'object') {
            state = { ...state, ...patch };
          }
          const next = await resolveNext(current, state);
          trace.push({ step: steps, node: current, next });
          if (onStep) onStep({ step: steps, node: current, next, state });
          current = next;
        }

        return { ...state, __trace: trace };
      },
    };
  }
}

module.exports = { StateGraph, START, END };
