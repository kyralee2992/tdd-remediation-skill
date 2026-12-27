'use strict';
function parseModelAction(llmResult) {
  return JSON.parse(String(llmResult));
}
module.exports = { parseModelAction };
