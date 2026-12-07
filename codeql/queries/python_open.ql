/**
 * @name AI-suggested sink: open
 * @kind problem
 * @problem.severity warning
 * @id ai-sink/python/open
 */
import python

from Call c
where c.getFunc().(Name).getId() = "open"
select c, "AI-suggested sink 'open' (path_traversal) called here"
