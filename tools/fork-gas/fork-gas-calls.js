{
  calls: [],
  stack: [],
  enter: function (f) {
    var c = { depth: this.stack.length + 1, type: f.getType(), from: toHex(f.getFrom()), to: toHex(f.getTo()), gas: f.getGas(), input: toHex(f.getInput()).slice(0, 74) };
    this.calls.push(c);
    this.stack.push(this.calls.length - 1);
  },
  exit: function (r) {
    var i = this.stack.pop();
    var c = this.calls[i];
    c.gasUsed = r.getGasUsed();
    var e = r.getError();
    if (e) c.error = "" + e;
    c.output = toHex(r.getOutput()).slice(0, 138);
  },
  fault: function (log, db) {},
  result: function (ctx, db) {
    var out = { type: ctx.type, from: toHex(ctx.from), to: toHex(ctx.to), gas: ctx.gas, gasUsed: ctx.gasUsed, intrinsicGas: ctx.intrinsicGas, output: toHex(ctx.output).slice(0, 138), calls: this.calls };
    if (ctx.error) out.error = "" + ctx.error;
    this.calls = [];
    this.stack = [];
    return out;
  }
}
