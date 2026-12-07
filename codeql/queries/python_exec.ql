/**
 * @name AI-suggested sink: exec
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/exec
 */
import python

from Call c
where c.getFunc().(Name).getId() = "exec"
select c, "AI-suggested sink 'exec' (command_injection) called here"
