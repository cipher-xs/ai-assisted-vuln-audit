/**
 * @name AI-suggested sink: system
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/system
 */
import python

from Call c
where c.getFunc().(Name).getId() = "system"
select c, "AI-suggested sink 'system' (command_injection) called here"
