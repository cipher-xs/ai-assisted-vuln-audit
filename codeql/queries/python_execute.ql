/**
 * @name AI-suggested sink: execute
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/execute
 */
import python

from Call c
where c.getFunc().(Name).getId() = "execute"
select c, "AI-suggested sink 'execute' (sql_injection) called here"
