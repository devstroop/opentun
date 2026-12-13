# CLI reference

Auto-generated from `--help`. Canonical long flags are shown; many aliases exist.

## opentun-edge

```text
Usage: opentun-edge [OPTIONS]

Options:
  -l, --listen <LISTEN>
          [default: 127.0.0.1:4433]
  -c, --config <CONFIG>
          
      --service-token <SERVICE_TOKEN>
          
      --service-token-hash <SERVICE_TOKEN_HASH>
          
      --max-connections <MAX_CONNECTIONS>
          
      --access-token <ACCESS_TOKEN>
          
      --access-token-hash <ACCESS_TOKEN_HASH>
          
      --dev-mode
          Allow running without a configured service token (development only)
      --admin-listen <ADMIN_LISTEN>
          [default: 127.0.0.1:20242]
      --admin-token <ADMIN_TOKEN>
          [default: ""]
      --control-sync-endpoint <CONTROL_SYNC_ENDPOINT>
          
      --control-sync-signing-key <CONTROL_SYNC_SIGNING_KEY>
          
      --control-sync-ca <CONTROL_SYNC_CA>
          
      --control-sync-cert <CONTROL_SYNC_CERT>
          
      --control-sync-key <CONTROL_SYNC_KEY>
          
      --allow-unsigned-snapshots
          
      --cert-path <CERT_PATH>
          
      --key-path <KEY_PATH>
          
      --certs-dir <CERTS_DIR>
          
      --ca-path <CA_PATH>
          
      --tls-min-version <TLS_MIN_VERSION>
          
      --log-format <LOG_FORMAT>
          [default: ""]
      --log-json
          
      --log-sample-rate <LOG_SAMPLE_RATE>
          
      --otlp-endpoint <OTLP_ENDPOINT>
          
  -h, --help
          Print help
```

## opentun-origin

```text
Usage: opentun-origin [OPTIONS]

Options:
  -e, --edge <EDGE>
          [default: 127.0.0.1:4433]
  -c, --config <CONFIG>
          
      --account-tag <ACCOUNT_TAG>
          [default: dev]
      --tunnel-secret <TUNNEL_SECRET>
          [default: secret]
      --ha-connections <HA_CONNECTIONS>
          [default: 4]
  -t, --target <TARGET>
          [default: 127.0.0.1:8080]
      --url <URL>
          
  -a, --account <ACCOUNT>
          [default: default]
      --service-token <SERVICE_TOKEN>
          
      --dev-mode
          
      --management-listen <MANAGEMENT_LISTEN>
          [default: 127.0.0.1:20241]
      --management-label <MANAGEMENT_LABEL>
          [default: ""]
      --management-service-ip <MANAGEMENT_SERVICE_IP>
          [default: 1.1.1.1:80]
      --management-diagnostics <MANAGEMENT_DIAGNOSTICS>
          [default: true] [possible values: true, false]
      --management-token <MANAGEMENT_TOKEN>
          
      --log-format <LOG_FORMAT>
          [default: ""]
      --log-json
          
      --log-sample-rate <LOG_SAMPLE_RATE>
          
      --otlp-endpoint <OTLP_ENDPOINT>
          
  -h, --help
          Print help
```

## opentun-client

```text
Usage: opentun-client [OPTIONS]

Options:
  -c, --config <CONFIG>                    [default: config.toml]
      --edge <EDGE>                        
      --service-token <SERVICE_TOKEN>      
      --local-listen <LOCAL_LISTEN>        
      --target <TARGET>                    
      --dev-mode                           
      --log-format <LOG_FORMAT>            [default: ""]
      --log-json                           
      --log-sample-rate <LOG_SAMPLE_RATE>  
      --otlp-endpoint <OTLP_ENDPOINT>      
  -h, --help                               Print help
  -V, --version                            Print version
```

## opentun-control

```text
Usage: opentun-control [OPTIONS]

Options:
      --admin-listen <ADMIN_LISTEN>          [default: 127.0.0.1:20242]
      --admin-token <ADMIN_TOKEN>            [default: ""]
      --sync-listen <SYNC_LISTEN>            
      --sync-cert <SYNC_CERT>                
      --sync-key <SYNC_KEY>                  
      --sync-ca <SYNC_CA>                    
      --sync-signing-key <SYNC_SIGNING_KEY>  
      --audit-store-path <AUDIT_STORE_PATH>  
      --k8s                                  
      --kubeconfig <KUBECONFIG>              
      --namespace <NAMESPACE>                
      --poll-seconds <POLL_SECONDS>          [default: 30]
      --ingress-class <INGRESS_CLASS>        
      --annotation <ANNOTATION>              [default: opentun.io/tunnel-id]
      --edge-admin-url <EDGE_ADMIN_URL>      
      --edge-admin-token <EDGE_ADMIN_TOKEN>  
      --log-format <LOG_FORMAT>              [default: ""]
      --log-json                             
  -h, --help                                 Print help
```

## opentun-k8s

```text
Usage: opentun-k8s [OPTIONS]

Options:
      --kubeconfig <KUBECONFIG>              
      --namespace <NAMESPACE>                
      --poll-seconds <POLL_SECONDS>          [default: 30]
      --ingress-class <INGRESS_CLASS>        
      --annotation <ANNOTATION>              [default: opentun.io/tunnel-id]
      --edge-admin-url <EDGE_ADMIN_URL>      
      --edge-admin-token <EDGE_ADMIN_TOKEN>  
  -h, --help                                 Print help
```

