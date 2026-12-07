/**
 * @name AI-suggested sink: load
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/load
 */
import python

from Call c
where c.getFunc().(Name).getId() = "load"
select c, "AI-suggested sink 'load' (insecure_deserialization) called here"
