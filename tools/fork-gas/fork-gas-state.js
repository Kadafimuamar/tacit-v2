{
  calls: [],
  stack: [],
  sums: [0],
  refund: 0,
  steps: 0,
  failed: 0,
  step: function (log, db) {
    this.steps++;
    if (log.getStateGasCost) {
      var c = log.getStateGasCost();
      if (c) this.sums[this.sums.length - 1] += c;
    }
    this.refund = log.getRefund();
  },
  enter: function (f) {
    var c = { depth: this.stack.length + 1, type: f.getType(), from: toHex(f.getFrom()), to: toHex(f.getTo()), gas: f.getGas(), input: toHex(f.getInput()).slice(0, 74) };
    this.calls.push(c);
    this.stack.push(this.calls.length - 1);
    this.sums.push(0);
  },
  exit: function (r) {
    var i = this.stack.pop();
    var c = this.calls[i];
    c.gasUsed = r.getGasUsed();
    var e = r.getError();
    if (e) c.error = "" + e;
    c.output = toHex(r.getOutput()).slice(0, 138);
    var s = this.sums.pop();
    if (e) this.failed++;
    else this.sums[this.sums.length - 1] += s;
  },
  fault: function (log, db) {},
  result: function (ctx, db) {
    var out = { type: ctx.type, from: toHex(ctx.from), to: toHex(ctx.to), gas: ctx.gas, gasUsed: ctx.gasUsed, intrinsicGas: ctx.intrinsicGas, output: toHex(ctx.output).slice(0, 138), calls: this.calls,
                stateGasSteps: this.sums[0], refundCounter: this.refund, steps: this.steps, failedFrames: this.failed };
    if (ctx.error) out.error = "" + ctx.error;
    this.calls = [];
    this.stack = [];
    this.sums = [0];
    this.refund = 0;
    this.steps = 0;
    this.failed = 0;
    return out;
  }
}
