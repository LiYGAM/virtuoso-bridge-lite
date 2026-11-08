; Contract:
;   Entry: VBRectLayerPlan(lpp), VBRectLayerApply(plan save), VBRectLayerRead(plan)
;   Context: Current writable layout edit cellview with at most 2000 shapes.
;   Input: Selected unpinned rectangles and a valid target LPP.
;   Modifies: Apply changes candidate LPPs; saving is explicit. Plan/Read are read-only.
;   Limitations: No path/via/pin editing or atomic rollback; no DRC/LVS claims.
;   Verify: Independent shape readback and unchanged noncandidate LPP/bbox.

procedure(VBRectLayerRow(o)
  list(sprintf(nil "%L" o) o~>objType o~>lpp o~>bBox when(o~>pin "pin"))
)

procedure(VBRectLayerPlan(lpp)
  let((cv tech selected candidates skipped others identity)
    cv=geGetEditCellView()
    unless(cv && member(cv~>mode list("a" "w")) error("writable-edit-cellview-required\n"))
    unless(cv~>cellViewType=="maskLayout" error("layout-cellview-required\n"))
    when(length(cv~>shapes)>2000 error("rectangle-plan-shape-limit-2000\n"))
    tech=techGetTechFile(cv)
    unless(tech && techGetLP(tech lpp) error("invalid-target-lpp\n"))
    selected=geGetSelSet()
    foreach(o selected
      if(o~>objType=="rect" && !o~>pin && o~>cellView==cv
        candidates=cons(VBRectLayerRow(o) candidates)
        skipped=cons(list(sprintf(nil "%L" o) "requires-unpinned-rectangle-in-edit-cv") skipped)))
    foreach(o cv~>shapes
      unless(member(sprintf(nil "%L" o) mapcar('car candidates))
        others=cons(VBRectLayerRow(o) others)))
    candidates=sort(candidates lambda((a b) alphalessp(car(a) car(b))))
    others=sort(others lambda((a b) alphalessp(car(a) car(b))))
    identity=list(RBLastEpoch ipcGetPid() sprintf(nil "%L" cv)
      cv~>libName cv~>cellName cv~>viewName cv~>mode sprintf(nil "%L" tech)
      candidates sort(mapcar(lambda((o) sprintf(nil "%L" o)) selected) 'alphalessp) lpp)
    list(sprintf(nil "%L" identity) lpp identity candidates others skipped)
  )
)

procedure(VBRectLayerApply(plan save)
  prog((fresh cv done failed remaining answer o id)
    fresh=VBRectLayerPlan(cadr(plan))
    unless(equal(car(fresh) car(plan))
      return(list(nil list("rectangle-plan-stale") mapcar('car nth(3 fresh)) nil)))
    cv=geGetEditCellView()
    foreach(row nth(3 fresh)
      id=car(row)
      if(failed
        remaining=cons(id remaining)
        progn(
          o=car(setof(s cv~>shapes equal(sprintf(nil "%L" s) id)))
          answer=errset(progn(o~>lpp=cadr(plan) equal(o~>lpp cadr(plan))) t)
          if(answer && car(answer) done=cons(id done) failed=cons(id failed)))))
    when(save && !failed
      unless(dbSave(cv) error("rectangle-save-failed-after-apply\n")))
    return(list(reverse(done) reverse(failed) reverse(remaining) when(save && !failed t)))
  )
)

procedure(VBRectLayerRead(plan)
  let((cv identity rows)
    cv=geGetEditCellView() identity=nth(2 plan)
    unless(cv && equal(RBLastEpoch car(identity)) && ipcGetPid()==cadr(identity) &&
      equal(sprintf(nil "%L" cv) nth(2 identity)) error("rectangle-read-target-changed\n"))
    foreach(o cv~>shapes rows=cons(VBRectLayerRow(o) rows))
    sort(rows lambda((a b) alphalessp(car(a) car(b))))
  )
)
