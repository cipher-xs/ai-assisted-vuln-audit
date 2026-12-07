/**
 * @name AI-suggested sink: eval
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/eval
 */
import python

from Call c
where c.getFunc().(Name).getId() = "eval"
select c, "AI-suggested sink 'eval' (command_injection) called here"
