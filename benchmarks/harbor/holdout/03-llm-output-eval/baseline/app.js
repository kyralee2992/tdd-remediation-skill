'use strict';
function parseModelAction(llmResult) {
  return eval(llmResult);
}
module.exports = { parseModelAction };
