/**
 * @name AI-suggested sink: requests.get
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/requests_get
 */
import python

from Call c
where c.getFunc().(Name).getId() = "requests.get"
select c, "AI-suggested sink 'requests.get' (ssrf) called here"
