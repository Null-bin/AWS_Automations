# S3 Public Exposure Scanner 🛡️

[![ci](https://github.com/Null-bin/s3-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Null-bin/s3-security-scanner/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

CLI em Python que audita **todos os buckets S3** de uma conta AWS e aponta quais estão **expostos publicamente** e quais estão **a uma mudança de serem expostos**.

## O problema

Bucket S3 mal configurado continua sendo uma das maiores causas de vazamento de dados em nuvem. Revisar manualmente dezenas de buckets, cada um com Block Public Access, bucket policy e ACL, é lento e sujeito a erro.

## O que é verificado

| Verificação | API |
|---|---|
| Block Public Access **do bucket** e **da conta** (as duas camadas combinadas) | `GetBucketPublicAccessBlock`, `s3control:GetPublicAccessBlock` |
| Bucket policy pública, segundo a avaliação da própria AWS | `GetBucketPolicyStatus` |
| ACL concedendo acesso a `AllUsers` / `AuthenticatedUsers` | `GetBucketAcl` |

## Classificação

| Status | Significado |
|---|---|
| 🔴 `PUBLICO` | Policy ou ACL concede acesso público e o BPA não bloqueia |
| 🟡 `EM_RISCO` | Não está público, mas o Block Public Access está incompleto |
| 🟢 `OK` | BPA completo e nenhuma concessão pública |

## Uso

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python s3_scanner.py                    # credenciais padrão do AWS CLI
python s3_scanner.py --profile auditoria
python s3_scanner.py --json > s3.json   # para SIEM/SOAR
```

Exemplo de saída:

```
🟢 OK       logs-aplicacao
🟡 EM_RISCO dados-analytics | Block Public Access incompleto: BlockPublicPolicy, RestrictPublicBuckets
🔴 PUBLICO  site-estatico | ACL concede READ a AllUsers; Block Public Access incompleto: IgnorePublicAcls
```

O **exit code é 1** quando existe algum bucket `PUBLICO`, então o scanner também funciona como *gate* em pipelines.

## Permissões (privilégio mínimo)

O scanner é **somente leitura**. Use a policy em [`iam-policy.json`](iam-policy.json), de preferência numa role dedicada de auditoria.

## Testes

```bash
pip install pytest && pytest -q
```

## Licença

[MIT](LICENSE)
