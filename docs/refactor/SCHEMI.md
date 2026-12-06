# I 5 schemi ripetuti negli script `.rhai`

Generato da `cargo xtask script-audit` su v0.132.0. Classificazione per primitiva di rete (primo match vince, quindi ogni script sta in un solo schema). Riconoscitori applicati al codice senza le righe di commento.

## A — Sonda HTTP con scheme-per-porta

Itera `host.ports`, filtra su stato/porte web fisse, sceglie `http`/`https` dal numero di porta, chiama `http_get` (o `http_post`) verso un percorso fisso e decide dalla `status`/`body`. È la famiglia più numerosa (tutti gli `http-*` e i rilevatori di app web `*-exposed`). Cambiano solo URL, stringhe cercate e messaggi.

- **Riconoscitore:** `\bhttp_get\s*\(  oppure  \bhttp_post\s*\(`
- **File:** 320

**Esempio — `grafana-alloy-exposed.rhai`:**

```rhai
// @name: grafana-alloy-exposed
// @description: Detect an exposed Grafana Alloy (OTel collector) UI
// @category: monitoring
// @severity: low
// @tags: grafana, alloy, otel
// @author: rustymap
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 12345 { continue; }
    let resp = http_get(`http://${host.ip}:${p.port}/-/ready`, 3000);
    if resp.status == 200 {
        findings.push(#{ severity: "low", port: 12345, message: "Grafana Alloy UI/API reachable — its config can reveal scrape targets and credentials; restrict access" });
    }
}
```

<details><summary>Elenco file</summary>

- `active-elasticsearch-version.rhai`
- `active-http-title.rhai`
- `arangodb-exposed.rhai`
- `cadvisor-exposed.rhai`
- `clickhouse-no-auth.rhai`
- `coolify-exposed.rhai`
- `couchbase-exposed.rhai`
- `couchdb-no-auth.rhai`
- `docker-registry-exposed.rhai`
- `etcd-v3-no-auth.rhai`
- `flink-dashboard-exposed.rhai`
- `gitea-public-signup.rhai`
- `grafana-alloy-exposed.rhai`
- `http-actuator-beans.rhai`
- `http-actuator-exposed.rhai`
- `http-actuator-loggers.rhai`
- `http-actuator-mappings.rhai`
- `http-adminer-detect.rhai`
- `http-adminer.rhai`
- `http-airflow-detect.rhai`
- `http-airflow-login.rhai`
- `http-akaunting-detect.rhai`
- `http-alertmanager-ui.rhai`
- `http-apidocs-v3.rhai`
- `http-app-properties.rhai`
- `http-app-yml.rhai`
- `http-apple-site-assoc.rhai`
- `http-appsettings.rhai`
- `http-appsmith-detect.rhai`
- `http-argocd-detect.rhai`
- `http-artifactory-detect.rhai`
- `http-artifactory.rhai`
- `http-assetlinks.rhai`
- `http-authelia-detect.rhai`
- `http-authentik-detect.rhai`
- `http-aws-credentials.rhai`
- `http-awx-detect.rhai`
- `http-axis-camera.rhai`
- `http-axis2-admin.rhai`
- `http-bamboo-detect.rhai`
- `http-baserow-detect.rhai`
- `http-bash-history.rhai`
- `http-bitbucket-detect.rhai`
- `http-bitwarden-detect.rhai`
- `http-bookstack-detect.rhai`
- `http-budibase-detect.rhai`
- `http-cacti-detect.rhai`
- `http-camunda-detect.rhai`
- `http-caprover-detect.rhai`
- `http-casdoor-detect.rhai`
- `http-changedetection-detect.rhai`
- `http-citrix-adc.rhai`
- `http-citrix-detect.rhai`
- `http-clientaccess.rhai`
- `http-cobbler-detect.rhai`
- `http-cockpit-detect.rhai`
- `http-codeserver-detect.rhai`
- `http-coldfusion.rhai`
- `http-composer-json.rhai`
- `http-confluence-detect.rhai`
- `http-consul-ui.rhai`
- `http-coolify-detect.rhai`
- `http-cpanel-detect.rhai`
- `http-craftcms-detect.rhai`
- `http-crossdomain.rhai`
- `http-cryptpad-detect.rhai`
- `http-dahua-detect.rhai`
- `http-directadmin-detect.rhai`
- `http-directus-detect.rhai`
- `http-discourse-detect.rhai`
- `http-django-admin.rhai`
- `http-dockerfile.rhai`
- `http-dockge-detect.rhai`
- `http-dokploy-detect.rhai`
- `http-dokuwiki-detect.rhai`
- `http-drawio-detect.rhai`
- `http-druid-console.rhai`
- `http-drupal-detect.rhai`
- `http-ds-store.rhai`
- `http-elastichead.rhai`
- `http-elasticsearch-cat.rhai`
- `http-emby-detect.rhai`
- `http-env-exposed.rhai`
- `http-etherpad-detect.rhai`
- `http-excalidraw-detect.rhai`
- `http-exchange-ews.rhai`
- `http-f5-bigip.rhai`
- `http-filebrowser-detect.rhai`
- `http-filestash-detect.rhai`
- `http-firefly-detect.rhai`
- `http-flask-debug.rhai`
- `http-focalboard-detect.rhai`
- `http-foreman-detect.rhai`
- `http-formbricks-detect.rhai`
- `http-fortinet-detect.rhai`
- `http-freshrss-detect.rhai`
- `http-ghost-admin.rhai`
- `http-git-config-file.rhai`
- `http-git-exposed.rhai`
- `http-gitea-detect.rhai`
- `http-gitlab-detect.rhai`
- `http-glitchtip-detect.rhai`
- `http-gocd-detect.rhai`
- `http-gogs-detect.rhai`
- `http-gotify-detect.rhai`
- `http-grafana-login.rhai`
- `http-graphiql-detect.rhai`
- `http-graphql-playground.rhai`
- `http-grist-detect.rhai`
- `http-grocy-detect.rhai`
- `http-haproxy-stats.rhai`
- `http-harbor-detect.rhai`
- `http-healthchecks-detect.rhai`
- `http-hedgedoc-detect.rhai`
- `http-hg-exposed.rhai`
- `http-hikvision-detect.rhai`
- `http-homeassistant-detect.rhai`
- `http-horde-detect.rhai`
- `http-hystrix.rhai`
- `http-idea-config.rhai`
- `http-immich-detect.rhai`
- `http-invidious-detect.rhai`
- `http-invoiceninja-detect.rhai`
- `http-ispconfig-detect.rhai`
- `http-jaeger-ui.rhai`
- `http-jboss-console.rhai`
- `http-jellyfin-detect.rhai`
- `http-jenkins-script.rhai`
- `http-jira-detect.rhai`
- `http-jolokia.rhai`
- `http-joomla-detect.rhai`
- `http-jupyter-detect.rhai`
- `http-jupyterhub-detect.rhai`
- `http-kanboard-detect.rhai`
- `http-keycloak-admin.rhai`
- `http-keycloak-detect.rhai`
- `http-kibana-app.rhai`
- `http-kimai-detect.rhai`
- `http-laravel-debug.rhai`
- `http-librecmc-detect.rhai`
- `http-librenms-detect.rhai`
- `http-listmonk-detect.rhai`
- `http-magento-detect.rhai`
- `http-matomo-detect.rhai`
- `http-mattermost-detect.rhai`
- `http-mautic-detect.rhai`
- `http-mediawiki-detect.rhai`
- `http-memos-detect.rhai`
- `http-metabase-detect.rhai`
- `http-mikrotik-webfig.rhai`
- `http-miniflux-detect.rhai`
- `http-minio-console.rhai`
- `http-mlflow-detect.rhai`
- `http-monica-detect.rhai`
- `http-moodle-detect.rhai`
- `http-n8n-detect.rhai`
- `http-nacos-detect.rhai`
- `http-nagios-detect.rhai`
- `http-nautobot-detect.rhai`
- `http-netbox-detect.rhai`
- `http-netdata-detect.rhai`
- `http-netrc-exposed.rhai`
- `http-nextcloud-detect.rhai`
- `http-nextjs-detect.rhai`
- `http-nexus-detect.rhai`
- `http-nifi-detect.rhai`
- `http-nocodb-detect.rhai`
- `http-nodered-detect.rhai`
- `http-nomad-detect.rhai`
- `http-npmrc.rhai`
- `http-ntfy-detect.rhai`
- `http-observium-detect.rhai`
- `http-oidc-config.rhai`
- `http-open-dir.rhai`
- `http-opencart-detect.rhai`
- `http-openhab-detect.rhai`
- `http-openproject-detect.rhai`
- `http-opnsense-detect.rhai`
- `http-outline-detect.rhai`
- `http-owa-detect.rhai`
- `http-owncloud-detect.rhai`
- `http-package-json.rhai`
- `http-paloalto-gp.rhai`
- `http-paperless-detect.rhai`
- `http-penpot-detect.rhai`
- `http-pfsense-detect.rhai`
- `http-photoprism-detect.rhai`
- `http-phpbb-detect.rhai`
- `http-phpinfo-exposed.rhai`
- `http-phpinfo.rhai`
- `http-phpipam-detect.rhai`
- `http-phpmyadmin-detect.rhai`
- `http-phpmyadmin.rhai`
- `http-pihole-admin.rhai`
- `http-plane-detect.rhai`
- `http-planka-detect.rhai`
- `http-plausible-detect.rhai`
- `http-plesk-detect.rhai`
- `http-plex-detect.rhai`
- `http-posthog-detect.rhai`
- `http-prestashop-detect.rhai`
- `http-prometheus-fed.rhai`
- `http-prometheus-ui.rhai`
- `http-proxmox-detect.rhai`
- `http-pulse-vpn.rhai`
- `http-pydio-detect.rhai`
- `http-qbittorrent-detect.rhai`
- `http-qnap-detect.rhai`
- `http-radarr-detect.rhai`
- `http-rancher-detect.rhai`
- `http-ray-dashboard.rhai`
- `http-redash-detect.rhai`
- `http-redmine-detect.rhai`
- `http-robots.rhai`
- `http-rocketchat-detect.rhai`
- `http-roundcube-detect.rhai`
- `http-rstudio-detect.rhai`
- `http-rundeck-detect.rhai`
- `http-rundeck-login.rhai`
- `http-sabnzbd-detect.rhai`
- `http-seafile-detect.rhai`
- `http-searxng-detect.rhai`
- `http-security-txt.rhai`
- `http-semaphore-detect.rhai`
- `http-sentry-detect.rhai`
- `http-server-status.rhai`
- `http-server-tech.rhai`
- `http-sharepoint.rhai`
- `http-signoz-detect.rhai`
- `http-snipeit-detect.rhai`
- `http-solr-admin.rhai`
- `http-sonarqube-detect.rhai`
- `http-sonarr-detect.rhai`
- `http-sonicwall-detect.rhai`
- `http-spring-h2.rhai`
- `http-statping-detect.rhai`
- `http-stirlingpdf-detect.rhai`
- `http-strapi-detect.rhai`
- `http-struts-devmode.rhai`
- `http-struts-showcase.rhai`
- `http-superset-detect.rhai`
- `http-svn-wcdb.rhai`
- `http-swagger-exposed.rhai`
- `http-swagger-ui-detect.rhai`
- `http-swagger-ui-html.rhai`
- `http-synology-dsm.rhai`
- `http-taiga-detect.rhai`
- `http-teamcity-detect.rhai`
- `http-tomcat-examples.rhai`
- `http-tomcat-manager.rhai`
- `http-tooljet-detect.rhai`
- `http-traefik-dashboard.rhai`
- `http-transmission-rpc.rhai`
- `http-trilium-detect.rhai`
- `http-truenas-detect.rhai`
- `http-typo3-detect.rhai`
- `http-umami-detect.rhai`
- `http-unifi-detect.rhai`
- `http-uptime-kuma.rhai`
- `http-uptrace-detect.rhai`
- `http-vault-ui.rhai`
- `http-vaultwarden-detect.rhai`
- `http-vcenter-detect.rhai`
- `http-vikunja-detect.rhai`
- `http-virtualmin-detect.rhai`
- `http-vite-dev.rhai`
- `http-vmware-vcenter.rhai`
- `http-vscode-sftp.rhai`
- `http-wallabag-detect.rhai`
- `http-watchtower-detect.rhai`
- `http-webconfig.rhai`
- `http-webinf-webxml.rhai`
- `http-weblogic-console.rhai`
- `http-webmin-detect.rhai`
- `http-wekan-detect.rhai`
- `http-whatsupdocker-detect.rhai`
- `http-wikijs-detect.rhai`
- `http-woodpecker-ci.rhai`
- `http-wordpress-detect.rhai`
- `http-wp-debug-log.rhai`
- `http-wp-login.rhai`
- `http-wp-user-enum.rhai`
- `http-wp-xmlrpc-pingback.rhai`
- `http-wso2-detect.rhai`
- `http-xmlrpc-exposed.rhai`
- `http-yacht-detect.rhai`
- `http-zabbix-detect.rhai`
- `http-zeppelin-detect.rhai`
- `http-zimbra-detect.rhai`
- `http-zitadel-detect.rhai`
- `http-zoneminder-detect.rhai`
- `immich-exposed.rhai`
- `influxdb-no-auth.rhai`
- `jaeger-ui-exposed.rhai`
- `jellyfin-exposed.rhai`
- `jupyter-no-auth.rhai`
- `loki-exposed.rhai`
- `meilisearch-exposed.rhai`
- `minio-console-exposed.rhai`
- `mongo-express-exposed.rhai`
- `n8n-exposed.rhai`
- `nacos-exposed.rhai`
- `node-exporter-exposed.rhai`
- `ollama-exposed.rhai`
- `openobserve-exposed.rhai`
- `pocketbase-exposed.rhai`
- `prometheus-pushgateway-exposed.rhai`
- `qdrant-exposed.rhai`
- `redpanda-admin-exposed.rhai`
- `seaweedfs-exposed.rhai`
- `signoz-exposed.rhai`
- `sonarqube-exposed.rhai`
- `spark-master-ui-exposed.rhai`
- `supabase-exposed.rhai`
- `traefik-dashboard-exposed.rhai`
- `typesense-exposed.rhai`
- `uptime-kuma-exposed.rhai`
- `vault-no-auth.rhai`
- `victoriametrics-exposed.rhai`
- `weaviate-exposed.rhai`

</details>

## B — Sonda UDP attiva

Itera `host.ports`, filtra su una porta UDP fissa, costruisce un payload (spesso via `hex_decode`), chiama `udp_send` e cerca una firma nella risposta. Cambiano payload, firma e messaggio (memcached, snmp, ssdp, sip, …).

- **Riconoscitore:** `\budp_send\s*\(`
- **File:** 3

**Esempio — `memcached-info.rhai`:**

```rhai
// Active probe: memcached UDP "stats" leak. Memcached on UDP 11211 with
// no auth happily replies to "stats\r\n" with version + uptime + curr_items
// and is also a known UDP amplification vector (CVE-2018-1000115).
// @name: memcached-info
// @description: Detect memcached servers responding to unauthenticated UDP stats
// @category: vuln
// @severity: high
// @tags: memcached udp amplification ddos
// @cve: CVE-2018-1000115
// @references: https://nvd.nist.gov/vuln/detail/CVE-2018-1000115
// @author: rustymap
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 11211 { continue; }
    // Memcached UDP frame: 8-byte header + ASCII command
    //   2B req-id, 2B seq, 2B total dgrams, 2B reserved, then "stats\r\n"
    let req = hex_decode("0001000000010000") + "stats\r\n";
    let resp = udp_send(host.ip, p.port, req, 2000);
    if resp == "" { continue; }
    if regex_match("STAT version ", resp) {
        let ver = regex_capture("STAT version ([^\\r\\n]+)", resp);
        findings.push(#{
            severity: "high",
            port: p.port,
            message: `memcached UDP ${ver} responds to unauth stats — DDoS amplification risk (CVE-2018-1000115)`
        });
    }
}
```

<details><summary>Elenco file</summary>

- `memcached-info.rhai`
- `sip-options.rhai`
- `ssdp-upnp-info.rhai`

</details>

## C — Grab di banner TCP

Itera `host.ports`, filtra su una porta TCP fissa, chiama `tcp_send` (payload vuoto o comando), tronca/normalizza la risposta e la riporta come banner, a volte alzando la gravità su stringhe note (ftp-banner, smtp-banner, mysql-greeting, …).

- **Riconoscitore:** `\btcp_send\s*\(`
- **File:** 14

**Esempio — `smtp-starttls-check.rhai`:**

```rhai
// @name: smtp-starttls-check
// @description: Flag SMTP submission that does not advertise STARTTLS
// @category: mail
// @severity: low
// @tags: smtp, starttls, cleartext, mail
// @author: rustymap
// After EHLO an SMTP server lists its extensions. If STARTTLS is absent on
// a submission/relay port, credentials and mail can be sent in clear text.
// We only act when EHLO actually succeeded (a 250 reply) to avoid flagging
// a read that caught only the 220 greeting.
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 25 && p.port != 587 { continue; }
    let resp = tcp_send(host.ip, p.port, "EHLO rustymap.local\r\n", 3500);
    let low = resp.to_lower();
    if low.index_of("250") < 0 { continue; }
    if low.index_of("starttls") < 0 {
        findings.push(#{
            severity: "low",
            port: p.port,
            message: "SMTP does not advertise STARTTLS — mail/credentials can be sent in clear text"
        });
    }
}
```

<details><summary>Elenco file</summary>

- `active-anonymous-ftp.rhai`
- `active-redis-info.rhai`
- `android-adb-exposed.rhai`
- `clamav-clamd.rhai`
- `ftp-banner-info.rhai`
- `http-trace-enabled.rhai`
- `modern-redis-fork-info.rhai`
- `mysql-greeting.rhai`
- `nats-info.rhai`
- `rtsp-options.rhai`
- `smtp-banner.rhai`
- `smtp-starttls-check.rhai`
- `telnet-exposed.rhai`
- `zookeeper-ruok.rhai`

</details>

## D — Ragionatore su service-info (nessuna rete)

Nessuna chiamata di rete: ragiona su `p.service` già popolato dalle sonde integrate (`svc.product` / `svc.banner`), confronta stringhe e alza un finding. È la famiglia dei no-auth/versione-nota (redis-no-auth, mongodb-no-auth, old-openssh, …).

- **Riconoscitore:** `no http/tcp/udp + usa p.service / .product / .banner`
- **File:** 185

**Esempio — `kibana-no-auth.rhai`:**

```rhai
// @name: kibana-no-auth
// @description: Detect Kibana 5601 exposed without auth
// @category: vuln
// @severity: high
// @tags: kibana, dashboard
// Flag Kibana running without xpack.security — full ES read access.
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 5601 { continue; }
    let svc = p.service;
    if type_of(svc) != "map" { continue; }
    let prod = svc.product;
    if type_of(prod) != "string" { continue; }
    if prod.to_lower().contains("kibana") {
        findings.push(#{
            severity: "high",
            port: 5601,
            message: "Kibana on 5601 — verify xpack.security.enabled=true"
        });
    }
}
```

<details><summary>Elenco file</summary>

- `aerospike-banner-info.rhai`
- `amqp-activemq-banner.rhai`
- `amqp-rabbitmq-banner.rhai`
- `amqp-rabbitmq.rhai`
- `anonymous-ftp.rhai`
- `backup-exposed.rhai`
- `bacnet-banner-info.rhai`
- `clickhouse-native.rhai`
- `coap-banner-info.rhai`
- `cookie-flags-audit.rhai`
- `db-arangodb-banner.rhai`
- `db-cassandra-banner.rhai`
- `db-clickhouse-native.rhai`
- `db-cockroach-banner.rhai`
- `db-couchdb-banner.rhai`
- `db-db2-banner.rhai`
- `db-elasticsearch-banner.rhai`
- `db-influxdb-banner.rhai`
- `db-mariadb-banner.rhai`
- `db-memcached-banner.rhai`
- `db-mongodb-banner.rhai`
- `db-mssql-banner.rhai`
- `db-neo4j-banner.rhai`
- `db-oracle-tns-banner.rhai`
- `db-percona-banner.rhai`
- `db-postgres-banner.rhai`
- `db-redis-banner.rhai`
- `db-rethinkdb-banner.rhai`
- `default-cred-likely.rhai`
- `dnp3-banner-info.rhai`
- `dns-bind-banner.rhai`
- `dns-coredns-banner.rhai`
- `dns-knot-banner.rhai`
- `dns-nsd-banner.rhai`
- `dns-powerdns-banner.rhai`
- `dns-unbound-banner.rhai`
- `docker-registry-banner.rhai`
- `elasticsearch-open.rhai`
- `ethernetip-banner-info.rhai`
- `exposed-management.rhai`
- `finger-exposed.rhai`
- `ftp-bftpd-banner.rhai`
- `ftp-filezilla-banner.rhai`
- `ftp-filezilla.rhai`
- `ftp-microsoft.rhai`
- `ftp-msftpd-banner.rhai`
- `ftp-proftpd-detect.rhai`
- `ftp-pureftpd-detect.rhai`
- `ftp-pyftpdlib-banner.rhai`
- `ftp-servu-banner.rhai`
- `ftp-vsftpd-detect.rhai`
- `git-daemon-banner.rhai`
- `grafana-3000-exposed.rhai`
- `graphql-introspection.rhai`
- `greenplum-banner-info.rhai`
- `hashicorp-exposed.rhai`
- `http-admin-paths.rhai`
- `http-apache-banner.rhai`
- `http-caddy-banner.rhai`
- `http-cors-wildcard.rhai`
- `http-gunicorn-banner.rhai`
- `http-iis-banner.rhai`
- `http-jetty-banner.rhai`
- `http-kestrel-banner.rhai`
- `http-lighttpd-banner.rhai`
- `http-missing-security-headers.rhai`
- `http-nginx-banner.rhai`
- `http-openresty-banner.rhai`
- `http-tomcat-banner.rhai`
- `http-uvicorn-banner.rhai`
- `http-werkzeug-banner.rhai`
- `iec104-banner-info.rhai`
- `imap-courier-banner.rhai`
- `imap-courier.rhai`
- `imap-cyrus-banner.rhai`
- `imap-dovecot-banner.rhai`
- `imap-dovecot.rhai`
- `imap-exchange-banner.rhai`
- `ipmi-exposed.rhai`
- `ipp-printer-banner.rhai`
- `irc-ircd-banner.rhai`
- `irc-ngircd.rhai`
- `irc-unrealircd-banner.rhai`
- `irc-unrealircd.rhai`
- `jenkins-anonymous.rhai`
- `jwt-alg-none.rhai`
- `k8s-api-exposed.rhai`
- `kafka-banner-info.rhai`
- `kafka-no-auth.rhai`
- `kibana-5601-exposed.rhai`
- `kibana-no-auth.rhai`
- `ldap-ad-banner.rhai`
- `ldap-openldap-banner.rhai`
- `minecraft-banner-info.rhai`
- `modbus-banner-info.rhai`
- `modern-auth-exposed.rhai`
- `mongodb-banner.rhai`
- `mongodb-no-auth.rhai`
- `mqtt-mosquitto-banner.rhai`
- `mqtt-mosquitto.rhai`
- `mumble-banner-info.rhai`
- `mysql-mariadb.rhai`
- `mysql-version-bnr.rhai`
- `nats-banner-info.rhai`
- `ntp-banner-detect.rhai`
- `ntp-banner-info.rhai`
- `old-openssh.rhai`
- `pjl-printer-banner.rhai`
- `pop3-courier-banner.rhai`
- `pop3-dovecot-banner.rhai`
- `pop3-dovecot.rhai`
- `pop3-qpopper-banner.rhai`
- `portainer-exposed.rhai`
- `postgres-banner.rhai`
- `questdb-banner-info.rhai`
- `rdp-banner-detect.rhai`
- `rdp-banner-info.rhai`
- `redis-no-auth.rhai`
- `redis-version-bnr.rhai`
- `riak-banner-info.rhai`
- `rpcbind-banner-info.rhai`
- `rsync-banner-info.rhai`
- `rtsp-banner-info.rhai`
- `s7-banner-info.rhai`
- `scylla-banner-info.rhai`
- `sip-asterisk-banner.rhai`
- `sip-asterisk.rhai`
- `sip-freeswitch-banner.rhai`
- `sip-freeswitch.rhai`
- `sip-kamailio-banner.rhai`
- `smtp-exchange-banner.rhai`
- `smtp-exchange-bnr.rhai`
- `smtp-exim-banner.rhai`
- `smtp-exim-detect.rhai`
- `smtp-haraka-banner.rhai`
- `smtp-open-helo.rhai`
- `smtp-open-relay.rhai`
- `smtp-opensmtpd-banner.rhai`
- `smtp-postfix-banner.rhai`
- `smtp-postfix.rhai`
- `smtp-sendmail-banner.rhai`
- `smtp-sendmail.rhai`
- `smtp-submission-postfix.rhai`
- `sphinx-banner-info.rhai`
- `srt-banner-info.rhai`
- `ssh-bitvise-banner.rhai`
- `ssh-cisco-banner.rhai`
- `ssh-cisco-detect.rhai`
- `ssh-dropbear-detect.rhai`
- `ssh-gitlab-shell-banner.rhai`
- `ssh-huawei-detect.rhai`
- `ssh-libssh-banner.rhai`
- `ssh-libssh.rhai`
- `ssh-mikrotik-banner.rhai`
- `ssh-mikrotik-detect.rhai`
- `ssh-paramiko-banner.rhai`
- `ssh-paramiko.rhai`
- `ssh-tectia-banner.rhai`
- `svn-banner-info.rhai`
- `tarantool-banner-info.rhai`
- `teamspeak-banner-info.rhai`
- `telnet-busybox-banner.rhai`
- `telnet-busybox.rhai`
- `telnet-cisco-banner.rhai`
- `telnet-cisco-detect.rhai`
- `telnet-hp-banner.rhai`
- `telnet-linux-banner.rhai`
- `telnet-linux-login.rhai`
- `timescaledb-banner.rhai`
- `tls-cert-issues.rhai`
- `tls-deprecated.rhai`
- `vertica-banner-info.rhai`
- `victoriametrics-banner.rhai`
- `vmware-vsphere-8443.rhai`
- `vnc-no-auth.rhai`
- `vnc-realvnc-banner.rhai`
- `vnc-tigervnc-banner.rhai`
- `vnc-tightvnc-banner.rhai`
- `vnc-version-bnr.rhai`
- `winrm-banner-info.rhai`
- `x11-banner-info.rhai`
- `x11-open-detect.rhai`
- `xmpp-ejabberd-banner.rhai`
- `xmpp-prosody-banner.rhai`
- `zookeeper-banner-info.rhai`

</details>

## E — Solo presenza/stato porta

Nessuna chiamata di rete e nessuna lettura del service-info: alza un finding dal solo fatto che una porta attesa è aperta. Variante minima dello schema D.

- **Riconoscitore:** `no rete, no service-info, ha host.ports + findings.push`
- **File:** 85

**Esempio — `openvpn-exposed.rhai`:**

```rhai
// @name: openvpn-exposed
// @description: OpenVPN open
// @category: vpn
// @severity: info
// @tags: vpn, exposure
// @author: rustymap
for p in host.ports {
    if p.state != "open" { continue; }
    if p.port != 1194 { continue; }
    findings.push(#{ severity: "info", port: 1194, message: "OpenVPN open" });
}
```

<details><summary>Elenco file</summary>

- `activemq-openwire.rhai`
- `afp-exposed.rhai`
- `bacnet-exposed.rhai`
- `bmc-redfish.rhai`
- `cassandra-exposed.rhai`
- `chargen-service.rhai`
- `cleartext-protocols.rhai`
- `coap-exposed.rhai`
- `cockpit-exposed.rhai`
- `cockroachdb-exposed.rhai`
- `couchdb-native-exp.rhai`
- `cups-admin-exposed.rhai`
- `daytime-service.rhai`
- `db2-exposed.rhai`
- `discard-service.rhai`
- `dnp3-exposed.rhai`
- `dns-zone-transfer-hint.rhai`
- `docker-api-exposed.rhai`
- `dot-exposed.rhai`
- `echo-service.rhai`
- `es-transport-exposed.rhai`
- `ethernetip-exposed.rhai`
- `firebird-exposed.rhai`
- `git-daemon-exposed.rhai`
- `global-catalog-exp.rhai`
- `graylog-gelf-exposed.rhai`
- `hbase-master-exposed.rhai`
- `ident-service.rhai`
- `iec104-exposed.rhai`
- `ipp-cups-exposed.rhai`
- `isakmp-exposed.rhai`
- `iscsi-exposed.rhai`
- `jetdirect-exposed.rhai`
- `kerberos-exposed.rhai`
- `l2tp-exposed.rhai`
- `ldaps-exposed.rhai`
- `logstash-beats-exp.rhai`
- `lpd-exposed.rhai`
- `modbus-exposed.rhai`
- `mqtt-anonymous.rhai`
- `msrpc-epmap-exposed.rhai`
- `mssql-default.rhai`
- `netbios-dgram-exp.rhai`
- `netbios-name-svc.rhai`
- `nfs-exposed.rhai`
- `niagara-fox-exposed.rhai`
- `nrpe-exposed.rhai`
- `nsq-exposed.rhai`
- `openldap-exposed.rhai`
- `openvpn-exposed.rhai`
- `oracle-tns-exposed.rhai`
- `pcanywhere-exposed.rhai`
- `portmap-service.rhai`
- `pptp-exposed.rhai`
- `profinet-exposed.rhai`
- `prometheus-no-auth.rhai`
- `proxmox-exposed.rhai`
- `pulsar-exposed.rhai`
- `rabbitmq-management.rhai`
- `rdp-exposed.rhai`
- `rdp-gateway-exposed.rhai`
- `redis-cluster-bus.rhai`
- `redis-sentinel-exp.rhai`
- `rethinkdb-exposed.rhai`
- `rexec-service.rhai`
- `rlogin-service.rhai`
- `rsh-service.rhai`
- `rsync-exposed.rhai`
- `s7comm-exposed.rhai`
- `sip-tls-exposed.rhai`
- `smb-exposed.rhai`
- `snmp-public.rhai`
- `snmptrap-service.rhai`
- `splunkd-mgmt-exposed.rhai`
- `svn-exposed.rhai`
- `tftp-service.rhai`
- `upnp-exposed.rhai`
- `vmware-authd.rhai`
- `vnc-http-exposed.rhai`
- `winbox-exposed.rhai`
- `winrm-http-exposed.rhai`
- `winrm-https-exposed.rhai`
- `x11-6001-exposed.rhai`
- `zabbix-agent-exposed.rhai`
- `zeromq-exposed.rhai`

</details>

## Quasi-corrispondenze / bespoke (0 file)

Script che non rientrano puliti in uno dei 5 schemi: non hanno il ciclo `host.ports` + `findings.push` atteso, oppure combinano primitive in modo atipico. Per ciascuno, perché devia:


---

**Copertura:** 607/607 negli schemi A–E, 0 bespoke.
