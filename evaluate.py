"""Rule-level FP/FN evaluation for independently labelled VeilCheck test corpora."""
from __future__ import annotations
import argparse, csv, json
from pathlib import Path
from veilcheck import RULES, scan

def evaluate(corpus: Path, manifest_path: Path) -> dict:
    corpus=corpus.resolve()
    manifest=json.loads(manifest_path.read_text(encoding="utf-8"))
    cases=manifest.get("cases")
    if not isinstance(cases,list) or not cases: raise ValueError("Manifest must contain a non-empty cases array")
    rule_ids=[rule[0] for rule in RULES]
    totals={rule:{"tp":0,"tn":0,"fp":0,"fn":0} for rule in rule_ids}
    seen=set(); details=[]
    for case in cases:
        case_id=case.get("id"); relative=case.get("path"); expected=case.get("expected")
        if not isinstance(case_id,str) or case_id in seen: raise ValueError("Case IDs must be unique strings")
        seen.add(case_id)
        if not isinstance(relative,str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise ValueError(f"{case_id}: path must be a safe relative directory")
        if not isinstance(expected,list) or any(item not in rule_ids for item in expected):
            raise ValueError(f"{case_id}: expected must contain known rule IDs")
        target=(corpus/relative).resolve()
        if corpus not in target.parents or not target.is_dir(): raise ValueError(f"{case_id}: case directory missing or outside corpus")
        report=scan(target,include_hidden=True)
        detected={finding["rule"] for finding in report["findings"]}
        for rule in rule_ids:
            truth=rule in expected; guess=rule in detected
            key="tp" if truth and guess else "fn" if truth else "fp" if guess else "tn"
            totals[rule][key]+=1
        details.append({"case_id":case_id,"expected":sorted(expected),"detected":sorted(detected),
                        "files_scanned":report["files_scanned"]})
    metrics={}
    for rule,counts in totals.items():
        tp,tn,fp,fn=(counts[k] for k in ("tp","tn","fp","fn"))
        div=lambda a,b: None if b==0 else a/b
        metrics[rule]={**counts,"precision":div(tp,tp+fp),"recall":div(tp,tp+fn),
                       "false_positive_rate":div(fp,fp+tn),"false_negative_rate":div(fn,fn+tp)}
    return {"project":"VeilCheck","evaluation_unit":"case-rule pair","case_count":len(cases),
            "rule_count":len(rule_ids),"metrics_by_rule":metrics,"cases":details,
            "provenance":"labelled test fixtures; not production prevalence or security certification"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus",type=Path); parser.add_argument("manifest",type=Path)
    parser.add_argument("--output",type=Path,default=Path("veilcheck-evaluation.json"))
    parser.add_argument("--csv-output",type=Path,default=Path("veilcheck-validation.csv"))
    args=parser.parse_args(); result=evaluate(args.corpus,args.manifest)
    args.output.write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding="utf-8")
    manifest=json.loads(args.manifest.read_text(encoding="utf-8"))
    provenance=manifest.get("provenance","synthetic")
    if provenance not in {"synthetic","labelled"}: raise ValueError("Manifest provenance must be synthetic or labelled")
    with args.csv_output.open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=["sample_id","expected","detected","provenance"])
        writer.writeheader()
        for case in result["cases"]:
            expected=set(case["expected"]); detected=set(case["detected"])
            for rule in (entry[0] for entry in RULES):
                writer.writerow({"sample_id":case["case_id"]+":"+rule,
                    "expected":str(rule in expected).lower(),"detected":str(rule in detected).lower(),
                    "provenance":"synthetic" if provenance=="synthetic" else "labelled"})
    print(json.dumps({k:v for k,v in result.items() if k!="cases"},indent=2,ensure_ascii=False))
if __name__=="__main__": main()
