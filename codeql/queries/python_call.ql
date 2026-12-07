/**
 * @name AI-suggested sink: call
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/call
 */
import python

from Call c
where c.getFunc().(Name).getId() = "call"
select c, "AI-suggested sink 'call' (command_injection) called here"
