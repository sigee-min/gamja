{{/* Single canonical normalization, validation, and rendering helpers for StorageTopology (v1alpha1). */}}

{{- define "gamja.isExactInt" -}}
{{- if or (kindIs "int" .) (kindIs "int64" .) (kindIs "uint64" .) -}}true
{{- else if kindIs "float64" . -}}
  {{- if eq . (float64 (int64 .)) -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{- define "gamja.checkClosedKeys" -}}
{{- $obj := index . 0 -}}
{{- $allowed := index . 1 -}}
{{- $ctx := index . 2 -}}
{{- if not (kindIs "map" $obj) -}}{{ fail (printf "%s must be an object" $ctx) }}{{- end -}}
{{- range $k, $_ := $obj -}}
  {{- if not (has $k $allowed) -}}{{ fail (printf "%s contains unknown field %q" $ctx $k) }}{{- end -}}
{{- end -}}
{{- end -}}

{{- define "gamja.checkLabelMap" -}}
{{- $obj := index . 0 -}}
{{- $ctx := index . 1 -}}
{{- $max := index . 2 -}}
{{- if not (kindIs "map" $obj) -}}{{ fail (printf "%s must be a map of strings" $ctx) }}{{- end -}}
{{- if gt (len $obj) $max -}}{{ fail (printf "%s cannot exceed %d entries" $ctx $max) }}{{- end -}}
{{- range $k, $v := $obj -}}
  {{- if or (empty $k) (gt (len $k) 128) (not (kindIs "string" $v)) (gt (len $v) 128) -}}
    {{- fail (printf "%s entry %q must have a 1..128 char key and string value <= 128 chars" $ctx $k) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{- define "gamja.topologyClaimName" -}}
{{- $fullname := index . 0 -}}
{{- $nodeId := index . 1 -}}
{{- $diskId := index . 2 -}}
{{- $name := printf "%s-%s-%s" $fullname $nodeId $diskId -}}
{{- if gt (len $name) 63 -}}
  {{- fail (printf "derived claim name %q exceeds Kubernetes 63-character limit; shorten fullname, node ID, or disk ID" $name) -}}
{{- end -}}
{{- $name -}}
{{- end -}}

{{- define "gamja.isExplicitTopology" -}}
{{- if or (ne .Values.storageTopology nil) (ne .Values.storageTopologyRef nil) (not (empty .Values.storageTopologyManifest)) -}}true{{- end -}}
{{- end -}}

{{- define "gamja.resolveTopologySpec" -}}
{{- $hasInline := ne .Values.storageTopology nil -}}
{{- $hasRef := ne .Values.storageTopologyRef nil -}}
{{- $hasManifest := not (empty .Values.storageTopologyManifest) -}}
{{- if and $hasInline (or $hasRef $hasManifest) -}}
  {{- fail "storageTopology is mutually exclusive with storageTopologyRef and storageTopologyManifest" -}}
{{- end -}}
{{- if and $hasManifest (not $hasRef) -}}
  {{- fail "storageTopologyManifest requires storageTopologyRef to pin name and revision" -}}
{{- end -}}
{{- if $hasInline -}}
  {{- .Values.storageTopology | toJson -}}
{{- else if $hasRef -}}
  {{- $ref := .Values.storageTopologyRef -}}
  {{- include "gamja.checkClosedKeys" (list $ref (list "name" "namespace" "revision") "storageTopologyRef") -}}
  {{- $name := dig "name" "" $ref | toString -}}
  {{- $ns := dig "namespace" "" $ref | toString -}}
  {{- $rev := dig "revision" "" $ref | toString -}}
  {{- if or (empty $name) (not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" $name)) -}}
    {{- fail "storageTopologyRef.name must be a valid DNS label (1..63 chars)" -}}
  {{- end -}}
  {{- if and (not (empty $ns)) (ne $ns .Release.Namespace) -}}
    {{- fail (printf "storageTopologyRef.namespace %q must match release namespace %q (cross-namespace CR references are rejected)" $ns .Release.Namespace) -}}
  {{- end -}}
  {{- if or (empty $rev) (gt (len $rev) 128) -}}
    {{- fail "storageTopologyRef.revision must be a non-empty pinned revision (1..128 chars)" -}}
  {{- end -}}
  {{- $cr := dict -}}
  {{- if $hasManifest -}}
    {{- $parsed := fromYaml .Values.storageTopologyManifest -}}
    {{- if or (not (kindIs "map" $parsed)) (hasKey $parsed "Error") (empty $parsed) -}}
      {{- fail "storageTopologyManifest must be a valid single YAML GamjaStorageTopology resource" -}}
    {{- end -}}
    {{- $cr = $parsed -}}
  {{- else -}}
    {{- $looked := lookup "storage.gamja.io/v1alpha1" "GamjaStorageTopology" .Release.Namespace $name -}}
    {{- if empty $looked -}}
      {{- fail (printf "GamjaStorageTopology %s/%s not found; apply the CR before install/upgrade or pass --set-file storageTopologyManifest=<file> for offline rendering" .Release.Namespace $name) -}}
    {{- end -}}
    {{- $cr = $looked -}}
  {{- end -}}
  {{- if ne (dig "apiVersion" "" $cr | toString) "storage.gamja.io/v1alpha1" -}}
    {{- fail (printf "GamjaStorageTopology apiVersion must be storage.gamja.io/v1alpha1 (got %q)" (dig "apiVersion" "" $cr | toString)) -}}
  {{- end -}}
  {{- if ne (dig "kind" "" $cr | toString) "GamjaStorageTopology" -}}
    {{- fail (printf "storageTopologyRef target kind must be GamjaStorageTopology (got %q)" (dig "kind" "" $cr | toString)) -}}
  {{- end -}}
  {{- $meta := dig "metadata" (dict) $cr -}}
  {{- if ne (dig "name" "" $meta | toString) $name -}}
    {{- fail (printf "GamjaStorageTopology metadata.name %q does not match storageTopologyRef.name %q" (dig "name" "" $meta | toString) $name) -}}
  {{- end -}}
  {{- $crNs := dig "namespace" "" $meta | toString -}}
  {{- if and (not (empty $crNs)) (ne $crNs .Release.Namespace) -}}
    {{- fail (printf "GamjaStorageTopology metadata.namespace %q must match release namespace %q" $crNs .Release.Namespace) -}}
  {{- end -}}
  {{- $annRev := dig "annotations" "storage.gamja.io/revision" "" $meta | toString -}}
  {{- $rv := dig "resourceVersion" "" $meta | toString -}}
  {{- $actualRev := default $rv $annRev -}}
  {{- if or (empty $actualRev) (ne $actualRev $rev) -}}
    {{- fail (printf "GamjaStorageTopology %s/%s revision %q does not match pinned storageTopologyRef.revision %q" .Release.Namespace $name $actualRev $rev) -}}
  {{- end -}}
  {{- $spec := dig "spec" nil $cr -}}
  {{- if not (kindIs "map" $spec) -}}
    {{- fail (printf "GamjaStorageTopology %s/%s is missing object spec" .Release.Namespace $name) -}}
  {{- end -}}
  {{- $spec | toJson -}}
{{- end -}}
{{- end -}}

{{- define "gamja.resolveTopology" -}}
{{- $fullname := include "gamja.fullname" . -}}
{{- $rawReplicas := .Values.agent.replicaCount -}}
{{- if not (include "gamja.isExactInt" $rawReplicas) -}}
  {{- fail (printf "agent.replicaCount must be an integer (got %v)" $rawReplicas) -}}
{{- end -}}
{{- $agentReplicas := int64 $rawReplicas -}}
{{- if or (lt $agentReplicas 1) (eq $agentReplicas 2) (gt $agentReplicas 64) -}}
  {{- fail "agent.replicaCount must be 1 or an integer >= 3 (up to 64)" -}}
{{- end -}}
{{- if not (include "gamja.isExplicitTopology" .) -}}
  {{- if and (gt $agentReplicas 1) (ne .Values.storage.claimMode "template") -}}
    {{- fail "agent.replicaCount >= 3 requires storage.claimMode=template" -}}
  {{- end -}}
  {{- if and (gt $agentReplicas 1) (not (empty .Values.storage.existingClaim)) -}}
    {{- fail "agent.replicaCount >= 3 rejects shared storage.existingClaim; use claimMode=template or explicit storageTopology" -}}
  {{- end -}}
  {{- if and (gt $agentReplicas 1) (or (not (empty .Values.storage.additionalDevices)) (not (empty .Values.storage.candidateDevices))) -}}
    {{- fail "agent.replicaCount >= 3 rejects global additionalDevices/candidateDevices fan-out; use explicit storageTopology for per-node disks" -}}
  {{- end -}}
  {{- $nodes := list -}}
  {{- range $idx := until (int $agentReplicas) -}}
    {{- $nodeId := printf "replica-%d" $idx -}}
    {{- $primaryPath := include "gamja.primaryPath" $ -}}
    {{- $disks := list (dict
      "diskId" "primary"
      "primary" true
      "kind" "independent"
      "devicePath" $primaryPath
      "volumeMode" $.Values.storage.volumeMode
      "mediaClass" "ssd"
      "diskClass" ""
      "tierRole" ""
      "labels" (dict)
      "shardsOverride" 0
      "backingDevices" (list)
      "claimName" (ternary (include "gamja.claim" $) (printf "data-%s-agent-%d" $fullname $idx) (eq $agentReplicas 1))
      "provision" (dict)
      "poolMembers" (list)
    ) -}}
    {{- $nodes = append $nodes (dict
      "nodeId" $nodeId
      "podName" (printf "%s-agent-%d" $fullname $idx)
      "rack" $.Values.agent.rack
      "zone" ""
      "primaryAffinity" -1
      "hostname" ""
      "nodeSelector" (dict)
      "affinity" (dict)
      "tolerations" (list)
      "disks" $disks
    ) -}}
  {{- end -}}
  {{- dict "mode" "homogeneous" "nodeCount" $agentReplicas "expectedPoolId" (lower .Values.storage.expectedPoolId) "nodes" $nodes | toJson -}}
{{- else -}}
  {{- if .Values.formatJob.enabled -}}
    {{- fail "formatJob cannot run with explicit storageTopology; initialize each node claim individually before starting agents" -}}
  {{- end -}}
  {{- if .Values.inspectionJob.enabled -}}
    {{- fail "inspectionJob cannot run with explicit storageTopology; inspect each node's config and claims individually" -}}
  {{- end -}}
  {{- if or (not (empty .Values.storage.existingClaim)) (not (empty .Values.storage.additionalDevices)) (not (empty .Values.storage.candidateDevices)) (not (empty .Values.storage.expectedPoolId)) -}}
    {{- fail "legacy storage.existingClaim, additionalDevices, candidateDevices, and expectedPoolId cannot be combined with explicit storageTopology" -}}
  {{- end -}}
  {{- $spec := include "gamja.resolveTopologySpec" . | fromJson -}}
  {{- if not (kindIs "map" $spec) -}}{{ fail "storageTopology must be an object" }}{{- end -}}
  {{- include "gamja.checkClosedKeys" (list $spec (list "schemaVersion" "nodeCount" "expectedPoolId" "nodes") "storageTopology") -}}
  {{- if ne (dig "schemaVersion" "" $spec | toString) "v1alpha1" -}}
    {{- fail (printf "storageTopology.schemaVersion must be \"v1alpha1\" (got %q)" (dig "schemaVersion" "" $spec | toString)) -}}
  {{- end -}}
  {{- $expectedPoolId := dig "expectedPoolId" "" $spec | toString | lower -}}
  {{- if not (empty $expectedPoolId) -}}
    {{- if or (not (regexMatch "^[0-9a-f]{32}$" $expectedPoolId)) (eq $expectedPoolId "00000000000000000000000000000000") -}}
      {{- fail "storageTopology.expectedPoolId must be a nonzero 32-hex Pool UUID" -}}
    {{- end -}}
  {{- end -}}
  {{- $rawNodes := dig "nodes" nil $spec -}}
  {{- if or (not (kindIs "map" $rawNodes)) (empty $rawNodes) -}}
    {{- fail "storageTopology.nodes must be a non-empty map keyed by stable node ID" -}}
  {{- end -}}
  {{- $nodeIds := keys $rawNodes | sortAlpha -}}
  {{- $count := int64 (len $nodeIds) -}}
  {{- if or (lt $count 1) (eq $count 2) (gt $count 64) -}}
    {{- fail (printf "storageTopology node count %d must be 1 or an integer >= 3 (up to 64)" $count) -}}
  {{- end -}}
  {{- if hasKey $spec "nodeCount" -}}
    {{- $nc := get $spec "nodeCount" -}}
    {{- if not (include "gamja.isExactInt" $nc) -}}
      {{- fail (printf "storageTopology.nodeCount must be an integer (got %v)" $nc) -}}
    {{- end -}}
    {{- if ne (int64 $nc) $count -}}
      {{- fail (printf "storageTopology.nodeCount (%d) disagrees with nodes map cardinality (%d)" (int64 $nc) $count) -}}
    {{- end -}}
  {{- end -}}
  {{- if and (ne $agentReplicas 1) (ne $agentReplicas $count) -}}
    {{- fail (printf "agent.replicaCount (%d) disagrees with storageTopology node count (%d)" $agentReplicas $count) -}}
  {{- end -}}
  {{- $seenClaims := dict -}}
  {{- $seenHosts := dict -}}
  {{- $normalizedNodes := list -}}
  {{- range $nodeId := $nodeIds -}}
    {{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$" $nodeId) -}}
      {{- fail (printf "storageTopology node ID %q must be a lowercase DNS label (1..32 chars)" $nodeId) -}}
    {{- end -}}
    {{- $nctx := printf "storageTopology.nodes[%s]" $nodeId -}}
    {{- $node := get $rawNodes $nodeId -}}
    {{- include "gamja.checkClosedKeys" (list $node (list "scheduling" "primaryAffinity" "disks") $nctx) -}}
    {{- if not (hasKey $node "scheduling") -}}{{ fail (printf "%s.scheduling is required" $nctx) }}{{- end -}}
    {{- $sched := get $node "scheduling" -}}
    {{- include "gamja.checkClosedKeys" (list $sched (list "hostname" "zone" "rack" "nodeSelector" "affinity" "tolerations") (printf "%s.scheduling" $nctx)) -}}
    {{- $hostname := dig "hostname" "" $sched | toString -}}
    {{- $zone := dig "zone" "" $sched | toString -}}
    {{- $rack := dig "rack" "" $sched | toString -}}
    {{- $nodeSelector := dig "nodeSelector" (dict) $sched -}}
    {{- include "gamja.checkLabelMap" (list $nodeSelector (printf "%s.scheduling.nodeSelector" $nctx) 64) -}}
    {{- $affinity := dig "affinity" (dict) $sched -}}
    {{- if not (kindIs "map" $affinity) -}}{{ fail (printf "%s.scheduling.affinity must be an object" $nctx) }}{{- end -}}
    {{- $tolerations := dig "tolerations" (list) $sched -}}
    {{- if or (not (kindIs "slice" $tolerations)) (gt (len $tolerations) 64) -}}{{ fail (printf "%s.scheduling.tolerations must be an array (<= 64 items)" $nctx) }}{{- end -}}
    {{- if not (empty $hostname) -}}
      {{- if gt (len $hostname) 253 -}}{{ fail (printf "%s.scheduling.hostname exceeds 253 chars" $nctx) }}{{- end -}}
      {{- if hasKey $seenHosts $hostname -}}{{ fail (printf "duplicate scheduling.hostname %q across nodes (distinct host placement required)" $hostname) }}{{- end -}}
      {{- $_ := set $seenHosts $hostname $nodeId -}}
      {{- if and (hasKey $nodeSelector "kubernetes.io/hostname") (ne (get $nodeSelector "kubernetes.io/hostname") $hostname) -}}
        {{- fail (printf "%s.scheduling.nodeSelector[kubernetes.io/hostname] conflicts with scheduling.hostname %q" $nctx $hostname) -}}
      {{- end -}}
      {{- $nodeSelector = merge (dict "kubernetes.io/hostname" $hostname) $nodeSelector -}}
    {{- else if hasKey $nodeSelector "kubernetes.io/hostname" -}}
      {{- $selHost := get $nodeSelector "kubernetes.io/hostname" -}}
      {{- if hasKey $seenHosts $selHost -}}{{ fail (printf "duplicate kubernetes.io/hostname %q across nodes (distinct host placement required)" $selHost) }}{{- end -}}
      {{- $_ := set $seenHosts $selHost $nodeId -}}
    {{- end -}}
    {{- if gt (len $zone) 128 -}}{{ fail (printf "%s.scheduling.zone exceeds 128 chars" $nctx) }}{{- end -}}
    {{- if and (not (empty $rack)) (or (gt (len $rack) 128) (not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" $rack))) -}}
      {{- fail (printf "%s.scheduling.rack %q is invalid" $nctx $rack) -}}
    {{- end -}}
    {{- $primaryAffinity := -1 -}}
    {{- if hasKey $node "primaryAffinity" -}}
      {{- $pa := get $node "primaryAffinity" -}}
      {{- if not (include "gamja.isExactInt" $pa) -}}{{ fail (printf "%s.primaryAffinity must be an integer 0..=100" $nctx) }}{{- end -}}
      {{- $paInt := int64 $pa -}}
      {{- if or (lt $paInt 0) (gt $paInt 100) -}}{{ fail (printf "%s.primaryAffinity must be within 0..=100" $nctx) }}{{- end -}}
      {{- $primaryAffinity = $paInt -}}
    {{- end -}}
    {{- $rawDisks := dig "disks" nil $node -}}
    {{- if or (not (kindIs "map" $rawDisks)) (empty $rawDisks) -}}
      {{- fail (printf "%s.disks must be a non-empty map keyed by stable disk ID" $nctx) -}}
    {{- end -}}
    {{- if gt (len $rawDisks) 32 -}}{{ fail (printf "%s.disks cannot exceed 32 disks" $nctx) }}{{- end -}}
    {{- $diskIds := keys $rawDisks | sortAlpha -}}
    {{- $seenPaths := dict -}}
    {{- $seenMountDirs := dict -}}
    {{- $primaryCount := 0 -}}
    {{- $primaryDisk := dict -}}
    {{- $extraDisks := list -}}
    {{- $nodeDeviceCount := 0 -}}
    {{- range $diskId := $diskIds -}}
      {{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,30}[a-z0-9])?$" $diskId) -}}
        {{- fail (printf "%s disk ID %q must be a lowercase DNS label (1..32 chars)" $nctx $diskId) -}}
      {{- end -}}
      {{- $dctx := printf "%s.disks[%s]" $nctx $diskId -}}
      {{- $disk := get $rawDisks $diskId -}}
      {{- include "gamja.checkClosedKeys" (list $disk (list "primary" "kind" "poolMembers" "source" "volumeMode" "devicePath" "imageCapacityBytes" "mediaClass" "diskClass" "tierRole" "labels" "shardsOverride" "backingDevices") $dctx) -}}
      {{- range $req := list "primary" "source" "volumeMode" "devicePath" "mediaClass" -}}
        {{- if not (hasKey $disk $req) -}}{{ fail (printf "%s.%s is required" $dctx $req) }}{{- end -}}
      {{- end -}}
      {{- $isPrimary := get $disk "primary" -}}
      {{- if not (kindIs "bool" $isPrimary) -}}{{ fail (printf "%s.primary must be a boolean" $dctx) }}{{- end -}}
      {{- $kind := dig "kind" "independent" $disk | toString -}}
      {{- if not (has $kind (list "independent" "poolMember" "candidate")) -}}
        {{- fail (printf "%s.kind must be independent, poolMember, or candidate (got %q)" $dctx $kind) -}}
      {{- end -}}
      {{- if $isPrimary -}}
        {{- if ne $kind "independent" -}}{{ fail (printf "%s primary disk must have kind=independent" $dctx) }}{{- end -}}
        {{- $primaryCount = add $primaryCount 1 -}}
      {{- end -}}
      {{- $volumeMode := get $disk "volumeMode" | toString -}}
      {{- if not (has $volumeMode (list "Block" "Filesystem")) -}}
        {{- fail (printf "%s.volumeMode must be Block or Filesystem (got %q)" $dctx $volumeMode) -}}
      {{- end -}}
      {{- if and (eq $kind "candidate") (ne $volumeMode "Block") -}}
        {{- fail (printf "%s candidate disk must use volumeMode=Block" $dctx) -}}
      {{- end -}}
      {{- $devicePath := get $disk "devicePath" | toString -}}
      {{- if eq $volumeMode "Block" -}}
        {{- if not (regexMatch "^/dev/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$" $devicePath) -}}
          {{- fail (printf "%s.devicePath %q is invalid for Block mode" $dctx $devicePath) -}}
        {{- end -}}
      {{- else -}}
        {{- if not (regexMatch "^/var/lib/gamja/[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$" $devicePath) -}}
          {{- fail (printf "%s.devicePath %q is invalid for Filesystem mode (must be under /var/lib/gamja/)" $dctx $devicePath) -}}
        {{- end -}}
        {{- $mountDir := dir $devicePath -}}
        {{- if hasKey $seenMountDirs $mountDir -}}
          {{- fail (printf "%s.devicePath mount directory %q collides with disk %q on node %s" $dctx $mountDir (get $seenMountDirs $mountDir) $nodeId) -}}
        {{- end -}}
        {{- $_ := set $seenMountDirs $mountDir $diskId -}}
      {{- end -}}
      {{- if hasKey $seenPaths $devicePath -}}
        {{- fail (printf "%s.devicePath %q collides with another disk on node %s" $dctx $devicePath $nodeId) -}}
      {{- end -}}
      {{- $_ := set $seenPaths $devicePath $diskId -}}
      {{- $imageCapacityBytes := int64 0 -}}
      {{- if hasKey $disk "imageCapacityBytes" -}}
        {{- $icb := get $disk "imageCapacityBytes" -}}
        {{- if or (not (include "gamja.isExactInt" $icb)) (lt (int64 $icb) 0) -}}
          {{- fail (printf "%s.imageCapacityBytes must be a non-negative integer" $dctx) -}}
        {{- end -}}
        {{- $imageCapacityBytes = int64 $icb -}}
      {{- end -}}
      {{- $mediaClass := get $disk "mediaClass" | toString -}}
      {{- if not (has $mediaClass (list "nvme" "ssd" "hdd")) -}}
        {{- fail (printf "%s.mediaClass must be nvme, ssd, or hdd (got %q)" $dctx $mediaClass) -}}
      {{- end -}}
      {{- $diskClass := dig "diskClass" "" $disk | toString -}}
      {{- if and (not (empty $diskClass)) (or (gt (len $diskClass) 64) (not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$" $diskClass))) -}}
        {{- fail (printf "%s.diskClass %q is invalid" $dctx $diskClass) -}}
      {{- end -}}
      {{- $tierRole := dig "tierRole" "" $disk | toString -}}
      {{- if not (empty $tierRole) -}}
        {{- if not (has $tierRole (list "hot" "hybrid" "cold")) -}}
          {{- fail (printf "%s.tierRole must be hot, hybrid, or cold (got %q)" $dctx $tierRole) -}}
        {{- end -}}
        {{- if eq $tierRole "cold" -}}
          {{- fail (printf "%s has tierRole=cold; dedicated Cold disks cannot be exposed to unqualified writes before policy enforcement (#3686)" $dctx) -}}
        {{- end -}}
      {{- end -}}
      {{- $labels := dig "labels" (dict) $disk -}}
      {{- include "gamja.checkLabelMap" (list $labels (printf "%s.labels" $dctx) 32) -}}
      {{- $shardsOverride := 0 -}}
      {{- if and (hasKey $disk "shardsOverride") (ne (get $disk "shardsOverride") nil) -}}
        {{- $so := get $disk "shardsOverride" -}}
        {{- if or (not (include "gamja.isExactInt" $so)) (lt (int64 $so) 1) (gt (int64 $so) 64) -}}
          {{- fail (printf "%s.shardsOverride must be an integer 1..=64" $dctx) -}}
        {{- end -}}
        {{- $shardsOverride = int64 $so -}}
      {{- end -}}
      {{- $backingDevices := list -}}
      {{- if and (hasKey $disk "backingDevices") (ne (get $disk "backingDevices") nil) -}}
        {{- $rawBacking := get $disk "backingDevices" -}}
        {{- if not (kindIs "slice" $rawBacking) -}}{{ fail (printf "%s.backingDevices must be an array of strings" $dctx) }}{{- end -}}
        {{- if gt (len $rawBacking) 64 -}}{{ fail (printf "%s.backingDevices cannot exceed 64 entries" $dctx) }}{{- end -}}
        {{- $seenBacking := dict -}}
        {{- range $bi, $bd := $rawBacking -}}
          {{- if or (not (kindIs "string" $bd)) (empty $bd) (gt (len $bd) 128) (not (regexMatch "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$" $bd)) -}}
            {{- fail (printf "%s.backingDevices[%d] %q is invalid" $dctx $bi $bd) -}}
          {{- end -}}
          {{- if hasKey $seenBacking $bd -}}
            {{- fail (printf "%s.backingDevices contains duplicate identifier %q" $dctx $bd) -}}
          {{- end -}}
          {{- $_ := set $seenBacking $bd true -}}
          {{- $backingDevices = append $backingDevices $bd -}}
        {{- end -}}
      {{- end -}}
      {{- $source := get $disk "source" -}}
      {{- include "gamja.checkClosedKeys" (list $source (list "existingClaim" "provision") (printf "%s.source" $dctx)) -}}
      {{- $hasExisting := hasKey $source "existingClaim" -}}
      {{- $hasProvision := hasKey $source "provision" -}}
      {{- if eq $hasExisting $hasProvision -}}
        {{- fail (printf "%s.source must specify exactly one of existingClaim or provision" $dctx) -}}
      {{- end -}}
      {{- $claimName := "" -}}
      {{- $provision := dict -}}
      {{- if $hasExisting -}}
        {{- $claimName = get $source "existingClaim" | toString -}}
        {{- if or (empty $claimName) (gt (len $claimName) 253) -}}
          {{- fail (printf "%s.source.existingClaim must be 1..253 chars" $dctx) -}}
        {{- end -}}
      {{- else -}}
        {{- $prov := get $source "provision" -}}
        {{- include "gamja.checkClosedKeys" (list $prov (list "capacity" "storageClass" "volumeMode" "accessMode") (printf "%s.source.provision" $dctx)) -}}
        {{- range $preq := list "capacity" "volumeMode" "accessMode" -}}
          {{- if not (hasKey $prov $preq) -}}{{ fail (printf "%s.source.provision.%s is required" $dctx $preq) }}{{- end -}}
        {{- end -}}
        {{- $cap := get $prov "capacity" | toString -}}
        {{- if not (regexMatch "^[1-9][0-9]*([.][0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei|K|M|G|T|P|E)?$" $cap) -}}
          {{- fail (printf "%s.source.provision.capacity %q is invalid" $dctx $cap) -}}
        {{- end -}}
        {{- $pvm := get $prov "volumeMode" | toString -}}
        {{- if ne $pvm $volumeMode -}}
          {{- fail (printf "%s.source.provision.volumeMode (%q) must match volumeMode (%q)" $dctx $pvm $volumeMode) -}}
        {{- end -}}
        {{- $am := get $prov "accessMode" | toString -}}
        {{- if not (has $am (list "ReadWriteOncePod" "ReadWriteOnce")) -}}
          {{- fail (printf "%s.source.provision.accessMode must be ReadWriteOncePod or ReadWriteOnce (got %q)" $dctx $am) -}}
        {{- end -}}
        {{- $scSet := hasKey $prov "storageClass" -}}
        {{- $scVal := "" -}}
        {{- if $scSet -}}
          {{- $rawSc := get $prov "storageClass" -}}
          {{- if eq $rawSc nil -}}
            {{- $scSet = false -}}
          {{- else if not (kindIs "string" $rawSc) -}}
            {{- fail (printf "%s.source.provision.storageClass must be a string or null" $dctx) -}}
          {{- else -}}
            {{- $scVal = $rawSc -}}
          {{- end -}}
        {{- end -}}
        {{- $claimName = include "gamja.topologyClaimName" (list $fullname $nodeId $diskId) -}}
        {{- $provision = dict "capacity" $cap "volumeMode" $pvm "accessMode" $am "storageClassSet" $scSet "storageClass" $scVal -}}
      {{- end -}}
      {{- if hasKey $seenClaims $claimName -}}
        {{- fail (printf "%s claim %q is already owned by %s (unique writable claim ownership required across all nodes)" $dctx $claimName (get $seenClaims $claimName)) -}}
      {{- end -}}
      {{- $_ := set $seenClaims $claimName $dctx -}}
      {{- $poolMembers := list -}}
      {{- if hasKey $disk "poolMembers" -}}
        {{- $rawMembers := get $disk "poolMembers" -}}
        {{- if not (kindIs "slice" $rawMembers) -}}{{ fail (printf "%s.poolMembers must be an array" $dctx) }}{{- end -}}
        {{- if and (ne $kind "independent") (not (empty $rawMembers)) -}}
          {{- fail (printf "%s.poolMembers is only allowed on kind=independent disks" $dctx) -}}
        {{- end -}}
        {{- if gt (len $rawMembers) 31 -}}{{ fail (printf "%s.poolMembers cannot exceed 31 entries" $dctx) }}{{- end -}}
        {{- range $mi, $m := $rawMembers -}}
          {{- $mctx := printf "%s.poolMembers[%d]" $dctx $mi -}}
          {{- include "gamja.checkClosedKeys" (list $m (list "claimName" "devicePath") $mctx) -}}
          {{- $mc := dig "claimName" "" $m | toString -}}
          {{- $mp := dig "devicePath" "" $m | toString -}}
          {{- if or (empty $mc) (gt (len $mc) 253) -}}{{ fail (printf "%s.claimName must be 1..253 chars" $mctx) }}{{- end -}}
          {{- if not (regexMatch "^/dev/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$" $mp) -}}{{ fail (printf "%s.devicePath %q is invalid" $mctx $mp) }}{{- end -}}
          {{- if hasKey $seenClaims $mc -}}{{ fail (printf "%s claim %q is already owned by %s" $mctx $mc (get $seenClaims $mc)) }}{{- end -}}
          {{- if hasKey $seenPaths $mp -}}{{ fail (printf "%s.devicePath %q collides with another device on node %s" $mctx $mp $nodeId) }}{{- end -}}
          {{- $_ := set $seenClaims $mc $mctx -}}
          {{- $_ := set $seenPaths $mp $mctx -}}
          {{- $poolMembers = append $poolMembers (dict "volumeName" (printf "member-%s-%d" $diskId $mi) "claimName" $mc "devicePath" $mp) -}}
        {{- end -}}
      {{- end -}}
      {{- $nodeDeviceCount = add $nodeDeviceCount 1 (len $poolMembers) -}}
      {{- $normDisk := dict
        "diskId" $diskId
        "volumeName" (printf "disk-%s" $diskId)
        "primary" $isPrimary
        "kind" $kind
        "devicePath" $devicePath
        "volumeMode" $volumeMode
        "imageCapacityBytes" $imageCapacityBytes
        "mediaClass" $mediaClass
        "diskClass" $diskClass
        "tierRole" $tierRole
        "labels" $labels
        "shardsOverride" $shardsOverride
        "backingDevices" $backingDevices
        "claimName" $claimName
        "provision" $provision
        "poolMembers" $poolMembers
      -}}
      {{- if $isPrimary -}}
        {{- $primaryDisk = $normDisk -}}
      {{- else -}}
        {{- $extraDisks = append $extraDisks $normDisk -}}
      {{- end -}}
    {{- end -}}
    {{- if ne $primaryCount 1 -}}
      {{- fail (printf "%s must declare exactly one disk with primary=true (got %d)" $nctx $primaryCount) -}}
    {{- end -}}
    {{- if gt $nodeDeviceCount 32 -}}
      {{- fail (printf "%s total devices including poolMembers and candidates cannot exceed 32 (got %d)" $nctx $nodeDeviceCount) -}}
    {{- end -}}
    {{- $orderedDisks := concat (list $primaryDisk) $extraDisks -}}
    {{- $normalizedNodes = append $normalizedNodes (dict
      "nodeId" $nodeId
      "podName" (printf "%s-agent-%s-0" $fullname $nodeId)
      "rack" $rack
      "zone" $zone
      "primaryAffinity" $primaryAffinity
      "hostname" $hostname
      "nodeSelector" $nodeSelector
      "affinity" $affinity
      "tolerations" $tolerations
      "disks" $orderedDisks
    ) -}}
  {{- end -}}
  {{- dict "mode" "explicit" "nodeCount" $count "expectedPoolId" $expectedPoolId "nodes" $normalizedNodes | toJson -}}
{{- end -}}
{{- end -}}

{{- define "gamja.agentConfigToml" -}}
{{- $root := index . 0 -}}
{{- $mode := index . 1 -}}
{{- $node := index . 2 -}}
{{- $expectedPoolId := index . 3 -}}
{{- $fullname := include "gamja.fullname" $root -}}
{{- $isExplicit := eq $mode "explicit" -}}
{{- if $isExplicit -}}
node_id = {{ $node.podName | quote }}
{{- else -}}
node_id = {{ printf "%s-agent" $fullname | quote }}
{{- end }}
{{- if $node.rack }}
rack = {{ $node.rack | quote }}
{{- end }}
{{- $devices := list }}
{{- $candidates := list }}
{{- if $isExplicit }}
{{- range $d := $node.disks }}
  {{- if eq $d.kind "candidate" }}
    {{- $candidates = append $candidates $d.devicePath }}
  {{- else }}
    {{- $devices = append $devices $d.devicePath }}
    {{- range $m := $d.poolMembers }}
      {{- $devices = append $devices $m.devicePath }}
    {{- end }}
  {{- end }}
{{- end }}
devices = {{ $devices | toJson }}
{{- else }}
devices = {{ include "gamja.devices" $root }}
{{- end }}
{{- if $expectedPoolId }}
expected_pool_id = {{ $expectedPoolId | lower | quote }}
{{- end }}
rpc_bind = {{ printf "0.0.0.0:%d" (int $root.Values.agent.rpcPort) | quote }}
metrics_bind = {{ printf "0.0.0.0:%d" (int $root.Values.agent.metricsPort) | quote }}
max_blocking_workers = {{ int $root.Values.agent.maxBlockingWorkers }}
drain_timeout_seconds = {{ int $root.Values.agent.drainTimeoutSeconds }}
{{- if $isExplicit }}
{{- if $candidates }}
join_candidates = {{ $candidates | toJson }}
{{- end }}
{{- else if $root.Values.storage.candidateDevices }}
join_candidates = {{ include "gamja.candidatePaths" $root }}
{{- end }}
allow_console_admin = {{ $root.Values.agent.allowConsoleAdmin }}
{{- if and $root.Values.s3.enabled $root.Values.function.enabled }}
s3_function_endpoint = {{ printf "https://%s-gw-function:%d" $fullname (int $root.Values.function.port) | quote }}
{{- end }}
{{- if $root.Values.idVault.enabled }}
id_vault_url = {{ printf "https://%s-id-vault:%d" $fullname (int $root.Values.idVault.port) | quote }}
{{- end }}
{{- if eq $root.Values.connection.mode "direct" }}
tls_dir = "/etc/gamja/tls"
{{- end }}

{{- if $root.Values.agent.limits }}
[limits]
{{- range $k, $v := $root.Values.agent.limits }}
{{ $k }} = {{ int64 $v }}
{{- end }}
{{- end }}

[storage]
journal_wait_ms = {{ int64 $root.Values.agent.storageSettings.journalWaitMs }}
{{- if $isExplicit }}
{{- $primaryDisk := first $node.disks }}
media_class = {{ $primaryDisk.mediaClass | quote }}
{{- if $primaryDisk.tierRole }}
tier_role = {{ $primaryDisk.tierRole | quote }}
{{- end }}
{{- if $node.zone }}
zone = {{ $node.zone | quote }}
{{- end }}
{{- if ge (int64 $node.primaryAffinity) 0 }}
primary_affinity = {{ int64 $node.primaryAffinity }}
{{- end }}
{{- $primaryMembers := list }}
{{- range $d := $node.disks }}
  {{- if eq $d.kind "poolMember" }}
    {{- $primaryMembers = append $primaryMembers $d.devicePath }}
  {{- end }}
{{- end }}
{{- range $d := $node.disks }}
  {{- if eq $d.kind "independent" }}

[[storage.microstore_disks]]
disk_id = {{ $d.diskId | quote }}
control_path = {{ $d.devicePath | quote }}
    {{- $memberPaths := list }}
    {{- if or $d.poolMembers (and $d.primary $primaryMembers) }}
      {{- $memberPaths = append $memberPaths $d.devicePath }}
      {{- range $m := $d.poolMembers }}{{- $memberPaths = append $memberPaths $m.devicePath }}{{- end }}
      {{- if $d.primary }}{{- range $mp := $primaryMembers }}{{- $memberPaths = append $memberPaths $mp }}{{- end }}{{- end }}
    {{- end }}
    {{- if $memberPaths }}
devices = {{ $memberPaths | toJson }}
    {{- end }}
media_class = {{ $d.mediaClass | quote }}
    {{- if $d.diskClass }}
disk_class = {{ $d.diskClass | quote }}
    {{- end }}
    {{- if $d.tierRole }}
tier_role = {{ $d.tierRole | quote }}
    {{- end }}
    {{- if gt (int64 $d.shardsOverride) 0 }}
shards_override = {{ int64 $d.shardsOverride }}
    {{- end }}
    {{- if $d.backingDevices }}
backing_devices = {{ $d.backingDevices | toJson }}
    {{- end }}
    {{- if $d.labels }}

[storage.microstore_disks.labels]
      {{- range $lk := keys $d.labels | sortAlpha }}
{{ $lk | quote }} = {{ get $d.labels $lk | quote }}
      {{- end }}
    {{- end }}
  {{- end }}
{{- end }}
{{- end }}

{{- if eq $root.Values.connection.mode "cluster" }}

[cluster]
controller_seeds = {{ $root.Values.connection.controllerSeeds | toJson }}
pki_dir = "/run/gamja/pki"
{{- if $isExplicit }}
dns_names = [{{ printf "%s-agent" $fullname | quote }}, {{ printf "%s-agent-headless" $fullname | quote }}, {{ printf "%s.%s-agent-headless" $node.podName $fullname | quote }}]
{{- else }}
dns_names = [{{ printf "%s-agent" $fullname | quote }}, {{ printf "%s-agent-headless" $fullname | quote }}]
{{- end }}
{{- end }}

{{- if or $root.Values.nfs.enabled $root.Values.webdav.enabled }}
[nfs_root]
tenant = {{ required "nfs.tenant must name an existing namespace for NFS or WebDAV" (trim $root.Values.nfs.tenant) | quote }}
dataset = {{ int64 $root.Values.nfs.dataset }}
create = {{ $root.Values.nfs.create }}
read_only = {{ $root.Values.nfs.readOnly }}
root_mode = {{ int $root.Values.nfs.rootMode }}
root_uid = {{ int $root.Values.nfs.rootUid }}
root_gid = {{ int $root.Values.nfs.rootGid }}
{{- end }}

{{- if $root.Values.agent.block.enabled }}

[block]
shard = {{ int $root.Values.agent.block.shard }}
{{- end }}
{{- end -}}

{{- define "gamja.agentPodTemplate" -}}
{{- $root := index . 0 -}}
{{- $mode := index . 1 -}}
{{- $node := index . 2 -}}
{{- $nodeCount := index . 3 -}}
{{- $configMapName := index . 4 -}}
{{- $configChecksum := index . 5 -}}
{{- $fullname := include "gamja.fullname" $root -}}
{{- $isExplicit := eq $mode "explicit" -}}
metadata:
  labels:
    {{- include "gamja.componentLabels" (list $root "agent") | nindent 4 }}
    {{- if $isExplicit }}
    gamja.io/node-id: {{ $node.nodeId | quote }}
    {{- end }}
  annotations:
    checksum/config: {{ $configChecksum }}
    {{- with $root.Values.agent.podAnnotations }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
spec:
  {{- if eq $root.Values.connection.mode "cluster" }}
  serviceAccountName: {{ $fullname }}-agent
  {{- end }}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: {{ int $root.Values.agent.terminationGracePeriodSeconds }}
  securityContext:
    {{- include "gamja.agentPodSecurity" $root | nindent 4 }}
  {{- with $root.Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- if $isExplicit }}
    {{- $mergedSel := merge (deepCopy $node.nodeSelector) (deepCopy (default $root.Values.nodeSelector $root.Values.agent.nodeSelector)) -}}
    {{- with $mergedSel }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
    {{- end }}
    {{- $affinity := deepCopy (ternary $node.affinity (default $root.Values.affinity $root.Values.agent.affinity) (not (empty $node.affinity))) -}}
    {{- if ge (int $nodeCount) 3 -}}
      {{- $antiRule := dict
        "labelSelector" (dict "matchLabels" (include "gamja.componentSelector" (list $root "agent") | fromYaml))
        "topologyKey" "kubernetes.io/hostname"
      -}}
      {{- $podAnti := dig "podAntiAffinity" (dict) $affinity -}}
      {{- $req := append (dig "requiredDuringSchedulingIgnoredDuringExecution" (list) $podAnti) $antiRule -}}
      {{- $_ := set $podAnti "requiredDuringSchedulingIgnoredDuringExecution" $req -}}
      {{- $_ := set $affinity "podAntiAffinity" $podAnti -}}
    {{- end -}}
    {{- with $affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- else }}
    {{- with (default $root.Values.nodeSelector $root.Values.agent.nodeSelector) }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
    {{- end }}
    {{- with (default $root.Values.affinity $root.Values.agent.affinity) }}
  affinity:
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- end }}
  {{- with (default $root.Values.topologySpreadConstraints $root.Values.agent.topologySpreadConstraints) }}
  topologySpreadConstraints:
    {{- include "gamja.topologySpreadConstraints" (list $root "agent" .) | nindent 4 }}
  {{- end }}
  {{- if and $isExplicit (not (empty $node.tolerations)) }}
  tolerations:
    {{- toYaml $node.tolerations | nindent 4 }}
  {{- else }}
    {{- with (default $root.Values.tolerations $root.Values.agent.tolerations) }}
  tolerations:
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- end }}
  containers:
    - name: agent
      image: {{ include "gamja.imageRef" (list $root $root.Values.images.agent) | quote }}
      imagePullPolicy: {{ $root.Values.images.agent.pullPolicy }}
      command: [/usr/local/bin/gamja-agent]
      args: [serve, /etc/gamja/agent.toml]
      securityContext:
        {{- include "gamja.containerSecurity" $root | nindent 8 }}
      ports:
        - name: rpc
          containerPort: {{ int $root.Values.agent.rpcPort }}
          protocol: TCP
        - name: metrics
          containerPort: {{ int $root.Values.agent.metricsPort }}
          protocol: TCP
      env:
        - name: GAMJA_NODE_ID
          valueFrom:
            fieldRef:
              fieldPath: metadata.name
        - name: GAMJA_CERT_IPS
          valueFrom:
            fieldRef:
              fieldPath: status.podIP
        - name: GAMJA_AGENT_ADVERTISE
          value: "$(GAMJA_CERT_IPS):{{ int $root.Values.agent.rpcPort }}"
        - name: GAMJA_SQS_REGION
          value: {{ $root.Values.sqs.region | quote }}
        {{- if $root.Values.sqs.endpointBase }}
        - name: GAMJA_SQS_ENDPOINT_BASE
          value: {{ $root.Values.sqs.endpointBase | quote }}
        {{- end }}
        - name: GAMJA_RDB_REGION
          value: {{ $root.Values.rdb.region | quote }}
        - name: GAMJA_RDB_CLUSTER
          value: {{ $root.Values.rdb.cluster | quote }}
        {{- include "gamja.k8sEnrollEnv" $root | nindent 8 }}
        {{- range $root.Values.agent.extraEnv }}
        - name: {{ .name }}
          value: {{ .value | quote }}
        {{- end }}
      startupProbe:
        httpGet:
          path: /readyz
          port: metrics
        periodSeconds: {{ $root.Values.probes.startup.periodSeconds }}
        timeoutSeconds: {{ $root.Values.probes.startup.timeoutSeconds }}
        failureThreshold: {{ $root.Values.probes.startup.failureThreshold }}
      readinessProbe:
        httpGet:
          path: /readyz
          port: metrics
        periodSeconds: {{ $root.Values.probes.readiness.periodSeconds }}
        timeoutSeconds: {{ $root.Values.probes.readiness.timeoutSeconds }}
        failureThreshold: {{ $root.Values.probes.readiness.failureThreshold }}
      livenessProbe:
        httpGet:
          path: /livez
          port: metrics
        periodSeconds: {{ $root.Values.probes.liveness.periodSeconds }}
        timeoutSeconds: {{ $root.Values.probes.liveness.timeoutSeconds }}
        failureThreshold: {{ $root.Values.probes.liveness.failureThreshold }}
      resources:
        {{- toYaml $root.Values.agent.resources | nindent 8 }}
      {{- if $isExplicit }}
        {{- $rawDevs := list }}
        {{- $fsMounts := list }}
        {{- range $d := $node.disks }}
          {{- if eq $d.volumeMode "Block" }}
            {{- $rawDevs = append $rawDevs (dict "name" $d.volumeName "devicePath" $d.devicePath) }}
          {{- else }}
            {{- $fsMounts = append $fsMounts (dict "name" $d.volumeName "mountPath" (dir $d.devicePath)) }}
          {{- end }}
          {{- range $m := $d.poolMembers }}
            {{- $rawDevs = append $rawDevs (dict "name" $m.volumeName "devicePath" $m.devicePath) }}
          {{- end }}
        {{- end }}
        {{- if $rawDevs }}
      volumeDevices:
        {{- range $rd := $rawDevs }}
        - {name: {{ $rd.name | quote }}, devicePath: {{ $rd.devicePath | quote }}}
        {{- end }}
        {{- end }}
      volumeMounts:
        - name: config
          mountPath: /etc/gamja
          readOnly: true
        - name: pki
          mountPath: /run/gamja/pki
        - name: tmp
          mountPath: /tmp
        {{- include "gamja.k8sEnrollVolumeMount" $root | nindent 8 }}
        {{- range $fm := $fsMounts }}
        - name: {{ $fm.name | quote }}
          mountPath: {{ $fm.mountPath | quote }}
        {{- end }}
        {{- if eq $root.Values.connection.mode "direct" }}
        - name: direct-tls
          mountPath: /etc/gamja/tls
          readOnly: true
        {{- end }}
      {{- else }}
      {{- with (include "gamja.rawDevices" $root | trim) }}
      volumeDevices:
        {{- . | nindent 8 }}
      {{- end }}
      volumeMounts:
        - name: config
          mountPath: /etc/gamja
          readOnly: true
        - name: pki
          mountPath: /run/gamja/pki
        - name: tmp
          mountPath: /tmp
        {{- include "gamja.k8sEnrollVolumeMount" $root | nindent 8 }}
        {{- if eq $root.Values.storage.volumeMode "Filesystem" }}
        - name: data
          mountPath: /var/lib/gamja/data
        {{- end }}
        {{- if eq $root.Values.connection.mode "direct" }}
        - name: direct-tls
          mountPath: /etc/gamja/tls
          readOnly: true
        {{- end }}
      {{- end }}
  volumes:
    - name: config
      configMap:
        name: {{ $configMapName }}
        items:
          - key: agent.toml
            path: agent.toml
    - name: pki
      emptyDir:
        sizeLimit: 16Mi
    - name: tmp
      emptyDir:
        sizeLimit: 16Mi
    {{- include "gamja.k8sEnrollVolume" $root | nindent 4 }}
    {{- if $isExplicit }}
      {{- range $d := $node.disks }}
    - name: {{ $d.volumeName | quote }}
      persistentVolumeClaim:
        claimName: {{ $d.claimName | quote }}
        {{- range $m := $d.poolMembers }}
    - name: {{ $m.volumeName | quote }}
      persistentVolumeClaim:
        claimName: {{ $m.claimName | quote }}
        {{- end }}
      {{- end }}
    {{- else }}
      {{- if or $root.Values.storage.existingClaim (eq $root.Values.storage.claimMode "standalone") }}
    - name: data
      persistentVolumeClaim:
        claimName: {{ include "gamja.claim" $root }}
      {{- end }}
      {{- include "gamja.memberClaims" $root | trim | nindent 4 }}
    {{- end }}
    {{- if eq $root.Values.connection.mode "direct" }}
    - name: direct-tls
      secret:
        secretName: {{ $root.Values.connection.directTlsSecret | quote }}
        defaultMode: 288
    {{- end }}
{{- end -}}
