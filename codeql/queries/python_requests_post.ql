/**
 * @name AI-suggested sink: requests.post
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/requests_post
 */
import python

from Call c
where c.getFunc().(Name).getId() = "requests.post"
select c, "AI-suggested sink 'requests.post' (ssrf) called here"
