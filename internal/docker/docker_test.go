package docker

import (
	"strings"
	"testing"

	"webops/internal/model"
)

func TestSecurityValidators(t *testing.T) {
	if err := ValidateContainerRef("web-nginx_1.0"); err != nil {
		t.Fatalf("valid container name failed: %v", err)
	}
	for _, bad := range []string{"", ";rm -rf /", "$(id)", "../etc", "foo bar", "-rf"} {
		if err := ValidateContainerRef(bad); err == nil {
			t.Fatalf("expected invalid container ref %q to be rejected", bad)
		}
	}
	if err := ValidateNetworkRef("app_net-1"); err != nil {
		t.Fatalf("valid network name failed: %v", err)
	}
	if err := ValidateNetworkRef("net;whoami"); err == nil {
		t.Fatalf("expected command injection in network ref to be rejected")
	}
	if _, err := ValidateRemovableContainerPath("/etc"); err == nil {
		t.Fatalf("expected protected /etc path removal to be rejected")
	}
	if p, err := ValidateRemovableContainerPath("/etc/nginx/conf.d/app.conf"); err != nil || p != "/etc/nginx/conf.d/app.conf" {
		t.Fatalf("expected normal file path allowed, got %q err=%v", p, err)
	}
	if _, err := ValidateExecShell("/bin/bash;id"); err == nil {
		t.Fatalf("expected invalid shell to be rejected")
	}
	if !IsSensitiveEnvKey("MYSQL_ROOT_PASSWORD") || !IsSensitiveEnvKey("JWT_SECRET") || IsSensitiveEnvKey("TZ") {
		t.Fatalf("sensitive env detection mismatch")
	}
}

func TestParseOverviewStatsInspectLSAndNetworks(t *testing.T) {
	host := &model.Host{ID: "h1", Name: "node-1"}
	rawOverview := `===WEBOPS_DK_META===
AVAILABLE=1
RUNNING=1
ENGINE_VERSION=27.3.1
API_VERSION=1.47
SERVER_OS=Ubuntu 22.04.4 LTS
ARCH=x86_64
STORAGE_DRIVER=overlay2
IMAGES_COUNT=12
NETWORKS_COUNT=4
VOLUMES_COUNT=6
===WEBOPS_DK_PS===
{"ID":"a1b2c3d4e5f678901234","Image":"nginx:1.27","Command":"\"nginx -g 'daemon off;'\"","CreatedAt":"2026-12-30 10:00:00 +0800 CST","Status":"Up 2 hours (healthy)","State":"running","Ports":"0.0.0.0:80->80/tcp, [::]:80->80/tcp, 443/tcp","Names":"edge-nginx","Networks":"app_net,bridge","Labels":"com.docker.compose.project=edge,com.docker.compose.service=nginx"}
{"ID":"ffeeddccbbaa99887766","Image":"redis:7","Command":"\"redis-server\"","CreatedAt":"2026-12-29 10:00:00 +0800 CST","Status":"Exited (0) 3 hours ago","State":"exited","Ports":"","Names":"cache-redis","Networks":"app_net","Labels":""}
`
	ov := ParseDockerOverview(host, rawOverview)
	if !ov.Available || !ov.Running || ov.EngineVersion != "27.3.1" {
		t.Fatalf("unexpected overview meta: %+v", ov)
	}
	if ov.ContainersTotal != 2 || ov.ContainersRunning != 1 || ov.ContainersStopped != 1 {
		t.Fatalf("unexpected container counts: total=%d run=%d stop=%d", ov.ContainersTotal, ov.ContainersRunning, ov.ContainersStopped)
	}
	if ov.Containers[0].Health != "healthy" || ov.Containers[0].ComposeProject != "edge" || len(ov.Containers[0].PortBindings) != 3 {
		t.Fatalf("unexpected container[0]: %+v", ov.Containers[0])
	}

	rawStats := `{"ID":"a1b2c3d4e5f678901234","Name":"edge-nginx","CPUPerc":"12.45%","MemUsage":"48.5MiB / 2GiB","MemPerc":"2.37%","NetIO":"1.5MB / 512kB","BlockIO":"10MB / 4.2MB","PIDs":"14"}`
	stats := ParseDockerStatsJSONLines(rawStats)
	if len(stats) != 1 || stats[0].CPUPerc != 12.45 || stats[0].PIDs != 14 || stats[0].MemUsageBytes <= 0 || stats[0].MemLimitBytes <= 0 {
		t.Fatalf("unexpected stats parse: %+v", stats)
	}

	rawLS := `__FMT_GNU__
total 24
drwxr-xr-x 1 root root 4096 2026-12-30 10:00:00.000000000 +0000 .
drwxr-xr-x 1 root root 4096 2026-12-30 10:00:00.000000000 +0000 ..
drwxr-xr-x 2 root root 4096 2026-12-30 10:01:02.000000000 +0000 conf.d
-rw-r--r-- 1 root root  648 2026-12-30 10:02:03.000000000 +0000 nginx.conf
lrwxrwxrwx 1 root root   11 2026-12-30 10:02:03.000000000 +0000 access.log -> /dev/stdout
`
	files := ParseContainerLSOutput("/etc/nginx", rawLS)
	if len(files) != 3 || !files[0].IsDir || files[0].Name != "conf.d" || files[1].Name != "access.log" || files[1].LinkTarget != "/dev/stdout" || files[2].Size != 648 {
		t.Fatalf("unexpected container ls parse: %+v", files)
	}

	rawNets := `[
  {
    "Id": "1111222233334444",
    "Name": "bridge",
    "Driver": "bridge",
    "Scope": "local",
    "IPAM": {"Config": [{"Subnet": "172.17.0.0/16", "Gateway": "172.17.0.1"}]},
    "Containers": {}
  },
  {
    "Id": "aaaa222233334444",
    "Name": "app_net",
    "Driver": "bridge",
    "Scope": "local",
    "Attachable": true,
    "IPAM": {"Config": [{"Subnet": "172.25.0.0/16", "Gateway": "172.25.0.1"}]},
    "Containers": {
      "a1b2c3d4e5f67890": {"Name": "edge-nginx", "IPv4Address": "172.25.0.2/16"}
    }
  }
]`
	nets, err := ParseDockerNetworksInspectJSON(rawNets)
	if err != nil || len(nets) != 2 {
		t.Fatalf("unexpected networks parse: err=%v nets=%+v", err, nets)
	}
	if nets[0].Name != "app_net" || nets[0].IsBuiltin || len(nets[0].Containers) != 1 || !nets[1].IsBuiltin {
		t.Fatalf("expected user network sorted first and builtin marked: %+v", nets)
	}

	cmd, err := BuildCreateNetworkCmd(CreateNetworkRequest{
		Name:       "media_net",
		Driver:     "bridge",
		Subnet:     "10.88.0.0/24",
		Gateway:    "10.88.0.1",
		Attachable: true,
	})
	if err != nil || !strings.Contains(cmd, "docker network create --driver 'bridge' --subnet '10.88.0.0/24' --gateway '10.88.0.1' --attachable 'media_net'") {
		t.Fatalf("unexpected create network cmd: err=%v cmd=%s", err, cmd)
	}
}
