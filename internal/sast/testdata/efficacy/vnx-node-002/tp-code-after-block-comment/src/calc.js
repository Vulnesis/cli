'use strict';

function evaluate(expr) {
~>  /* the caller trusts this */ return eval(expr);
}

function evaluateTwice(expr) {
~>  /* 1 */ eval(expr); /* 2 */
~>  /** inline doc */ const f = new Function('x', 'return ' + expr);
  return f;
}

module.exports = { evaluate, evaluateTwice };
