Introduction

MISP42 6.1.1 is an Enterprise Security fork of remg427/misp42splunk 6.1.0.
It uses the same app ID, configured instances and credential store.
Select Configuration > Enterprise Security to choose MISP instances and filters.
The refresh, incremental updates, five CSV exports, five threatlist inputs and
five optional ES correlation searches ship disabled. Start with the full refresh.
See the deployment, permissions and rollback guide before enabling them.
https://github.com/GiorgioOppo/misp42splunk/blob/codex/enterprise-security-6.1/docs/enterprise-security.md

This TA alows interaction between your [Splunk](www.splunk.com) search head (cluster) and one or several [MISP](http://www.misp-project.org/) instance(s). It is a versatile TA that acts as a wrapper of MISP API to either collect MISP information into Splunk (custom commands) or push information from Splunk to MISP (alert actions).
The TA is designed to be easy to install, set up and maintain using the Splunk GUI.

For additional information, please go to [misp42splunk](https://github.com/remg427/misp42splunk)
