'use strict';

function evaluate(expr) {
  /* return eval(expr); */
  /* old */ /* eval(expr) */
  /* removed */ // return eval(expr);
  /* unclosed: eval(expr)
     until here */
  return Number(expr);
}

module.exports = { evaluate };
