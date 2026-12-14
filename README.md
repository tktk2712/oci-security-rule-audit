# oci-security-rule-audit

OCIのSecurity List（SL）とNetwork Security Group（NSG）をCSVに抽出し、前回との差分をOCI Generative AIで評価してメール通知するツールです。

## 解説記事

[OCIのSecurity List/NSGを監査 - ルール差分検出と生成AIによるリスク評価](https://qiita.com/tktk2712/items/54c636959bdacb3999c5)

## 主な機能

- 指定コンパートメント・複数リージョンのVCNを検出し、SL・NSGのルールをCSVに抽出
- 抽出CSVの世代管理（保存世代数は設定可能）
- 最新と一つ前のCSVを比較し、追加・削除を差分CSVに保存
- 差分CSVだけをOCI Generative AIで評価し、評価サマリと推定料金を作成
- OCI Email Deliveryで評価サマリを本文に記載し、差分CSVを添付して送信

## 動作確認環境

- Linux
- Python 3.12
- Bash（抽出用設定ファイルの読み込みに使用）

Pythonは3.12で動作確認しています。3.12を必須とするものではありません。他のバージョンでの動作は未確認です。利用するOCI SDKが対応するPythonバージョンを使用してください。

以下の実行例では `python3` を使用します。SDKのインストールとプログラムの実行には、同じPython環境を使用してください。

## OCIポリシー
### 1. CSV抽出用
- OCI-Security-Audit: 認証ユーザーが所属するグループ
- NetworkCompartment: SL/NSGを抽出するコンパートメント

```bash
Allow group OCI-Security-Audit to read vcns in compartment NetworkCompartment
Allow group OCI-Security-Audit to read subnets in compartment NetworkCompartment
Allow group OCI-Security-Audit to read security-lists in compartment NetworkCompartment
Allow group OCI-Security-Audit to read vnics in compartment NetworkCompartment
Allow group OCI-Security-Audit to read network-security-groups in compartment NetworkCompartment
Allow group OCI-Security-Audit to {NETWORK_SECURITY_GROUP_LIST_SECURITY_RULES, NETWORK_SECURITY_GROUP_LIST_MEMBERS} in compartment NetworkCompartment
```

### 2. 生成AI評価用
- OCI-Security-Audit: 認証ユーザーが所属するグループ
- GenAICompartment: GenAIを実行するコンパートメント

```bash
Allow group OCI-Security-Audit to use generative-ai-chat in compartment GenAICompartment
```

### 3. Email Delivery送信用
- OCI-Security-Audit: 認証ユーザーが所属するグループ
- GenAICompartment: Email Deliveryを実行するコンパートメント

```bash
Allow group OCI-Security-Audit to use approved-senders in compartment MailCompartment
```
## ファイル構成

| ファイル | 役割 |
| --- | --- |
| `seclist2csv.py` | 指定リージョンのVCNを検出し、SL・NSGをCSVに抽出 |
| `seclist2csv.conf.example` | seclist2csv.pyの構成ファイル |
| `seclist_diff.py` | 最新と一つ前のCSVを比較し、差分CSVを保存・メール送信 |
| `seclist_genai.py` | seclist_diff.pyから呼び出され、差分CSVを生成AIで評価 |
| `seclist_diff.conf.example` | seclist_diff.pyおよびseclist_genai.pyの構成ファイル |
| `requirements.txt` | 必要なPythonパッケージとバージョンを記載 |

## 使用方法

### 1. パッケージのインストール

```bash
python3 -m pip install -r requirements.txt
```

### 2. 設定ファイルの準備

```bash
cp seclist2csv.conf.example seclist2csv.conf
cp seclist_diff.conf.example seclist_diff.conf
```

`<<` と `>>` を含む各プレースホルダー全体を、適切な値に置き換えてください。
- seclist2csv.conf
  - COMP_OCID: 抽出対象のコンパートメント
  - REGIONS: 対象リージョン

- seclist_diff.conf
  - smtp_host: OCI Email Delivery用のSMTP設定
  - from_address: Senderのメールアドレス
  - to_addresses: 宛先のメールアドレス
  - username: 承認済送信者のOCID
  - password_file: パスワードファイルでパスワードを指定する場合のファイル指定
  - compartment_id: 抽出対象のコンパートメント

SMTPパスワードをファイルから読み込む場合は、パスワードファイル　smtp_password.txtに実際のパスワードだけを1行で作成保存します。説明コメントや引用符は含めません。

権限を変更します。
```bash
chmod 600 seclist2csv.conf seclist_diff.conf smtp_password.txt
```

環境変数 `OCI_SMTP_PASSWORD` を使用する場合、パスワードファイルは不要です。その場合は上記の `chmod` 対象から `smtp_password.txt` を外してください。

### 3. CSV抽出

抽出結果がCSVでoutputフォルダに出力されます
```bash
python3 seclist2csv.py
```

### 4. 差分検出・AI評価・メール通知

メールを送らずに確認する場合：

```bash
python3 seclist_diff.py --no-mail
```

`--no-mail` はメール送信だけを抑制します。AI評価が有効なら、AI呼び出しと利用料金が発生します。AIも呼び出さずに差分だけを確認する場合：

```bash
python3 seclist_diff.py --no-mail --no-ai
```

メール通知を含めて実行する場合：

```bash
python3 seclist_diff.py
```

差分があり、メール設定が有効な場合に送信します。差分がない場合はAI評価・メール送信を行いません。AI評価に失敗した場合は、その旨を本文に記載して差分CSVを添付します。

## 注意事項

- AI評価は参考情報です。同一入力でも出力や重要度が変わる場合があり、正確性・安全性・実際の通信可否を保証しません。
- 推定料金はAPIのトークン使用量と設定単価から計算します。モデルを変更する場合は、単価と表示通貨の整合性も確認してください。
