{%- set features = commits | selectattr("type", "equalto", "feat") | list -%}
{%- set perfs = commits | selectattr("type", "equalto", "perf") | list -%}
{%- set fixes = commits | selectattr("type", "equalto", "fix") | list -%}
{%- set chores = commits | selectattr("type", "equalto", "chore") | list -%}
{%- set others = commits
    | rejectattr("type", "equalto", "feat")
    | rejectattr("type", "equalto", "perf")
    | rejectattr("type", "equalto", "fix")
    | rejectattr("type", "equalto", "chore")
    | list -%}
{%- include "release-notes/" ~ meta.tag ~ ".md" ignore missing -%}
{%- if features | length > 0 %}

### Features
{% for commit in features %}
- {{ commit.hash }}: {{ commit.subject }}{% if commit.handle %} (@{{ commit.handle }}){% endif %}
{%- endfor %}
{%- endif %}
{%- if perfs | length > 0 %}

### Performance
{% for commit in perfs %}
- {{ commit.hash }}: {{ commit.subject }}{% if commit.handle %} (@{{ commit.handle }}){% endif %}
{%- endfor %}
{%- endif %}
{%- if fixes | length > 0 %}

### Fixes
{% for commit in fixes %}
- {{ commit.hash }}: {{ commit.subject }}{% if commit.handle %} (@{{ commit.handle }}){% endif %}
{%- endfor %}
{%- endif %}
{%- if chores | length > 0 %}

### Chores
{% for commit in chores %}
- {{ commit.hash }}: {{ commit.subject }}{% if commit.handle %} (@{{ commit.handle }}){% endif %}
{%- endfor %}
{%- endif %}
{%- if others | length > 0 %}

### {% if (features | length) + (perfs | length) + (fixes | length) + (chores | length) > 0 %}Other Changes{% else %}Changes{% endif %}
{% for commit in others %}
- {{ commit.hash }}: {{ commit.subject }}{% if commit.handle %} (@{{ commit.handle }}){% endif %}
{%- endfor %}
{%- endif %}
{%- set contributors = commits | map(attribute="handle") | select("string") | unique | sort | list -%}
{%- if contributors | length > 0 %}

### Contributors
{% for handle in contributors %}
- @{{ handle }}
{%- endfor %}
{%- endif %}
