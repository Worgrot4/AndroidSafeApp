from pathlib import Path
import textwrap
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.table import Table
from matplotlib import image as mpimg

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'deliverables' / 'AndroidSafe_Final_Report.pdf'
FIG = ROOT / 'deliverables' / 'AndroidSafe_Overleaf_Source' / 'figures'

def page(pdf, title, body='', bullets=None, image=None, table=None):
    fig = plt.figure(figsize=(8.5, 11))
    ax = fig.add_axes([0.09, 0.07, 0.82, 0.86]); ax.axis('off')
    ax.text(0, 1, title, fontsize=18, weight='bold', va='top', color='#123b70')
    y = 0.93
    if body:
        for para in body.split('\n'):
            ax.text(0, y, '\n'.join(textwrap.wrap(para, 105)), fontsize=9.5, va='top', linespacing=1.35)
            y -= 0.075 + 0.018 * (len(para)//105)
    if bullets:
        for item in bullets:
            lines = textwrap.wrap(item, 98)
            ax.text(0.01, y, u'\u2022 ' + lines[0], fontsize=9.5, va='top')
            for line in lines[1:]:
                y -= .027; ax.text(.035, y, line, fontsize=9.5, va='top')
            y -= .05
    if table:
        t = ax.table(cellText=table[1:], colLabels=table[0], loc='upper left', bbox=[0, max(.15,y-.05), 1, .32])
        t.auto_set_font_size(False); t.set_fontsize(7.2)
        for cell in t.get_celld().values(): cell.set_edgecolor('#9aa8b8')
    if image:
        im = mpimg.imread(FIG / image)
        iax = fig.add_axes([.10, .18, .80, .60]); iax.imshow(im); iax.axis('off')
    pdf.savefig(fig); plt.close(fig)

def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    metrics = [['Model','Accuracy','Precision','Recall','F1','ROC-AUC','FPR'],
      ['Random forest','93.96%','92.43%','95.47%','93.93%','97.33%','7.50%'],
      ['RBF SVM','92.35%','89.73%','95.27%','92.42%','96.62%','10.45%'],
      ['Gaussian NB','80.66%','77.12%','86.01%','81.32%','85.60%','24.46%'],
      ['Logistic regression','87.71%','82.27%','95.47%','88.38%','94.55%','19.72%']]
    with PdfPages(OUT) as pdf:
        page(pdf,'AndroidSafe','A privacy-conscious Android APK threat analysis platform\n\nSenior Project Technical Report\n\nDecember 2026\n\nPrepared for academic research and presentation. This report describes the intended fully functioning system while clearly labeling verified implementation, target-state components, and remaining validation dependencies.')
        page(pdf,'Abstract','AndroidSafe is a web-accessible research platform for static Android application analysis. It combines APKTool-based decompilation, a fixed 30-feature extraction contract, group-separated machine-learning baselines, optional explanations, persistent scan metadata, and a cloud deployment path. The system is designed to preserve sensitive corpus material while exposing useful verdicts, confidence, provenance, and limitations to analysts. This report presents the requirements, architecture, data and model methodology, cloud design, security posture, verification evidence, and completion plan. Validation metrics shown here are validation-only results; the untouched test partition is intentionally not reported as completed.')
        page(pdf,'Executive Summary','AndroidSafe addresses the practical problem of rapidly screening Android packages without publishing sensitive malware or benign-app corpora. The finished application is intended to let an authenticated analyst upload an APK, receive a presigned private-upload URL, observe queued and analyzing states, and review a verdict with evidence and optional explanation.',bullets=['The web dashboard is delivered through S3 and CloudFront, with Cognito authentication and an API Gateway/Lambda control plane.','SQS decouples intake from APK analysis so expensive work is asynchronous and bounded.','RDS PostgreSQL stores relational metadata; private object storage holds APK artifacts and model bundles.','The model contract uses 30 static features and group-aware splits to reduce leakage.','The system is research-only: a benign verdict is not a safety guarantee, and supplied archives remain private.'])
        page(pdf,'Problem, Goals, and Scope','Android malware analysis is difficult when packages are large, heterogeneous, sensitive, or unavailable to a public service. AndroidSafe focuses on reproducible static analysis rather than dynamic execution. The project goal is a presentable, low-cost, auditable application that accepts APKs, produces bounded results, and supports research experiments without exposing corpus contents.')
        page(pdf,'Functional Requirements','The target system must authenticate users, enforce operator authorization, accept APK uploads, validate type and size, issue short-lived presigned URLs, create scan records, enqueue work, process packages asynchronously, return terminal states, expose scan history, and provide exportable JSON evidence. It must also support sample mode for demonstrations without requiring credentials or private APKs.')
        page(pdf,'System Architecture','The target deployment separates the browser, public control plane, private processing, and data stores. CloudFront serves immutable frontend assets. API Gateway routes authenticated requests to Lambda. SQS provides durable work delivery. The worker runs in a private VPC with controlled access to PostgreSQL and private object storage.',image='system_architecture.png')
        page(pdf,'End-to-End Scan Sequence','A normal scan begins when the analyst selects an APK. The API creates a scan and presigned upload URL; the browser uploads directly to private object storage; completion enqueues work; the worker decompiles and extracts features; the model service produces a verdict; and the API exposes the result. Explanations are optional and must never be represented as model certainty.',image='sequence_diagram.png')
        page(pdf,'Data Flow','The data flow is intentionally staged. Raw APK bytes remain in private storage, decompiled artifacts are short-lived, feature vectors are internal research artifacts, and only approved metadata and result summaries are exposed to the dashboard. Retention and deletion policies should be applied before any public demonstration.',image='data_flow_diagram.png')
        page(pdf,'Data Model and Provenance','Core entities are Sample, Scan, Feature, Classification, LLM Explanation, Sample Intel Match, and Threat Intel. Each scan references a sample fingerprint, timestamps, pipeline version, model name, score, terminal state, and failure code when applicable. Provenance records should include dataset source, acquisition date, archive hash, APK SHA-256, label source, extraction status, and split assignment.',image='entity_relationship_diagram.png')
        page(pdf,'Feature Contract','The current contract contains 30 static features: 20 permission indicators, five API/string counts, four manifest component counts, and one native-library flag. The contract is versioned so model artifacts, worker code, reports, and evaluations can be tied to the exact feature schema. Missing or malformed features must fail closed with a structured parse/runtime error rather than silently producing a misleading verdict.',image='ml_pipeline_a.png')
        page(pdf,'Corpus and Privacy','The inspected T16 corpus contained 10,000 input APKs, 9,957 valid rows, and 43 extraction failures: 23 parse failures and 20 runtime failures. The valid rows include 5,069 benign and 4,888 malicious labels. Family labels are sparse and weak: 89 published family labels cover 553 malware samples, while 4,371 malware samples lack a published family label. All malware and benign archives must remain outside Git, public storage, and this deliverable package.')
        page(pdf,'Training and Evaluation Protocol','The dataset is split group-wise by SHA/package/primary DEX identity into 7,967 training, 993 validation, and 997 untouched test rows. The 80/10/10 split prevents obvious package duplication leakage. Calibration and threshold selection must use training/validation data only. The final test partition must be evaluated once after the pipeline is frozen; no final test metrics are claimed in this report.')
        page(pdf,'Validation Results (T23)','These are validation-only metrics from the current private v2 calibration evidence. They are not production guarantees, family-classification scores, or untouched-test results.',table=metrics)
        page(pdf,'Cloud Deployment Target','The cost-conscious target uses one AWS region: S3/CloudFront for static assets, API Gateway HTTP API, Lambda for intake, Cognito for authentication, SQS for work, Lambda worker plus private APKTool/model layer, RDS PostgreSQL, and private S3 artifacts. GitHub Actions is intended to assume a narrowly scoped deployment role through GitHub OIDC and publish only the frontend. Raw datasets and APKs are never part of the public deployment.')
        page(pdf,'Security and Threat Model','Threats include malicious APK content, decompression bombs, path traversal, oversized uploads, credential leakage, replayed upload URLs, unauthorized scan access, model artifact tampering, and denial of service. Controls include size/type validation, streaming hashes, private buckets, short-lived URLs, least-privilege IAM, Cognito identity checks, SQS backpressure, subprocess limits, isolated worker networking, structured logging, and explicit failure states. Full OS-level sandboxing and dynamic-analysis isolation remain outside the current scope.')
        page(pdf,'Frontend and Analyst Experience','The target experience opens at a professional sign-in page, offers sample mode without credentials, and routes authenticated users to the dashboard. The dashboard shows totals, queued/analyzing/result states, scan history, filtering, result dialogs, technical details, JSON export, and clear research notices. Credentials and tokens remain in memory only. Sample data must be visibly synthetic and never mixed with live corpus results.')
        page(pdf,'Verification Evidence','Verified or locally exercised work includes backend tests, frontend lint/tests/type checking/build, Ruff, APKTool verification, local smoke tooling, archive inventory, health endpoints, S3/CloudFront publication, Cognito sign-in, API authorization paths, and private RDS networking configuration. Cloud automation still requires a successful GitHub OIDC run in the actual repository environment. A real F-Droid upload reached the worker but exposed a parse-coverage failure, so parse robustness must be improved before claiming universal APK support.')
        page(pdf,'Current State versus Target State',table=[['Area','Verified state','Target completion'],['Frontend','Built, published, authenticated dashboard','Stable automatic deploy'],['API','Health/auth/upload routes exercised','Operational monitoring and runbook'],['Worker','Packaged with model/APKTool layer','Broader parse coverage and retries'],['ML','v2 bundle and validation metrics','One untouched test evaluation'],['Data','Private inventory/provenance design','Controlled corpus import ledger'],['Automation','OIDC audit passes locally','GitHub-hosted run passes']])
        page(pdf,'Testing and Acceptance Plan','Acceptance requires: health live/ready return expected responses; unauthenticated protected routes return 401/403; authenticated upload creates a scan; a small known-good APK reaches a terminal result; malformed and unsupported APKs produce structured failures; duplicate uploads are fingerprinted; SQS retries do not duplicate terminal records; private buckets deny public access; frontend sample mode works offline; and CI builds and publishes after OIDC trust is verified.')
        page(pdf,'Limitations, Ethics, and Responsible Use','AndroidSafe is an academic research tool, not an antivirus product. Static features can miss obfuscation, dynamic behavior, native payloads, and novel families. Labels may be weak or time-dependent. Results should be interpreted with confidence, provenance, model version, and failure status. Malware archives are controlled research materials and must not be redistributed. Human review is required for consequential decisions.')
        page(pdf,'Implementation Roadmap','Priority one is operational correctness: fix worker parse failures, verify SQS-to-worker processing, and make terminal state transitions reliable. Priority two is release integrity: complete the untouched test evaluation, record immutable model/calibration hashes, and publish only aggregate evidence. Priority three is cloud operations: finish GitHub OIDC automation, alarms, retention, rollback, and a staging runbook. Presentation polish and report finalization follow the verified system behavior.')
        page(pdf,'Conclusion','AndroidSafe provides a coherent path from sensitive APK intake to reproducible static-analysis evidence. Its architecture is modular, its feature contract is explicit, and its cloud design is intentionally economical. The strongest claim supported today is that the core application, model pipeline, authentication, and deployment scaffolding exist and have been exercised in parts. Full completion requires closing parse coverage, one final untouched evaluation, and a successful automated deployment verification.')
        for name in ['system_architecture.png','sequence_diagram.png','data_flow_diagram.png','entity_relationship_diagram.png','gantt_chart.png','ml_pipeline_a.png','ml_pipeline_b.png']:
            page(pdf, 'Figure Appendix: ' + name, image=name)
    print(OUT)

if __name__ == '__main__': main()
