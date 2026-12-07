/**
 * @name AI-suggested sink: loads
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/loads
 */
import python

from Call c
where c.getFunc().(Name).getId() = "loads"
select c, "AI-suggested sink 'loads' (insecure_deserialization) called here"
