/**
 * @name AI-suggested sink: get
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/get
 */
import python

from Call c
where c.getFunc().(Name).getId() = "get"
select c, "AI-suggested sink 'get' (ssrf) called here"
