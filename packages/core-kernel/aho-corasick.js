// SPDX-License-Identifier: MIT
export class AhoCorasickMatcher {
  constructor(patterns = []) {
    this.nodes = [{ next: new Map(), fail: 0, out: [] }];
    for (const raw of patterns) {
      this.addPattern(raw);
    }
    this.build();
  }

  addPattern(raw) {
    const pat = String(raw || '').toLowerCase().trim();
    if (!pat) return;
    let state = 0;
    for (let i = 0; i < pat.length; i++) {
      const ch = pat[i];
      let nextState = this.nodes[state].next.get(ch);
      if (nextState === undefined) {
        nextState = this.nodes.length;
        this.nodes.push({ next: new Map(), fail: 0, out: [] });
        this.nodes[state].next.set(ch, nextState);
      }
      state = nextState;
    }
    if (!this.nodes[state].out.includes(pat)) {
      this.nodes[state].out.push(pat);
    }
  }

  build() {
    const queue = [];
    for (const [, nextState] of this.nodes[0].next.entries()) {
      this.nodes[nextState].fail = 0;
      queue.push(nextState);
    }
    let head = 0;
    while (head < queue.length) {
      const r = queue[head++];
      for (const [ch, u] of this.nodes[r].next.entries()) {
        queue.push(u);
        let f = this.nodes[r].fail;
        while (f !== 0 && !this.nodes[f].next.has(ch)) {
          f = this.nodes[f].fail;
        }
        const failTarget = this.nodes[f].next.get(ch) ?? 0;
        this.nodes[u].fail = failTarget;
        if (this.nodes[failTarget].out.length > 0) {
          this.nodes[u].out.push(...this.nodes[failTarget].out);
        }
      }
    }
  }

  search(text) {
    const src = String(text || '').toLowerCase();
    const matches = [];
    let state = 0;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      while (state !== 0 && !this.nodes[state].next.has(ch)) {
        state = this.nodes[state].fail;
      }
      state = this.nodes[state].next.get(ch) ?? 0;
      const out = this.nodes[state].out;
      if (out.length > 0) {
        for (const pat of out) {
          matches.push({ pattern: pat, endIndex: i });
        }
      }
    }
    return matches;
  }

  hasMatch(text) {
    const src = String(text || '').toLowerCase();
    let state = 0;
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      while (state !== 0 && !this.nodes[state].next.has(ch)) {
        state = this.nodes[state].fail;
      }
      state = this.nodes[state].next.get(ch) ?? 0;
      if (this.nodes[state].out.length > 0) return true;
    }
    return false;
  }
}