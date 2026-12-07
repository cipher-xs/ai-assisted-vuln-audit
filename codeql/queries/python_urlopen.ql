/**
 * @name AI-suggested sink: urlopen
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/urlopen
 */
import python

from Call c
where c.getFunc().(Name).getId() = "urlopen"
select c, "AI-suggested sink 'urlopen' (ssrf) called here"
