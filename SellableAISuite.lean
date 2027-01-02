/-!
  SellableAISuite.lean
  Lean blueprint for the sellable AI suite: contract gap auditing,
  dry-run safety brake, refund/LLM guard, and incident checklists.
  License: Apache 2.0
-/

namespace SellableAISuite

/-- A contract clause is either present or a gap. -/
inductive Clause where
  | present
  | missing
deriving DecidableEq, Repr

def gapCount : List Clause → Nat
  | [] => 0
  | Clause.missing :: rest => gapCount rest + 1
  | Clause.present :: rest => gapCount rest

theorem gapCount_le_length (cs : List Clause) :
    gapCount cs ≤ cs.length := by
  induction cs with
  | nil => simp [gapCount]
  | cons c rest ih =>
      cases c <;> simp [gapCount] <;> omega

theorem no_gaps_all_present {cs : List Clause}
    (h : gapCount cs = 0) (c : Clause) (hc : c ∈ cs) :
    c = Clause.present := by
  induction cs with
  | nil => simp at hc
  | cons head rest ih =>
      cases head with
      | missing => simp [gapCount] at h
      | present =>
          simp at hc
          cases hc with
          | inl hhead => exact hhead
          | inr hrest =>
              simp [gapCount] at h
              exact ih h hrest

/-- Dry-run safety brake: a destructive action runs for real only
    after a dry run has been reviewed and approved. -/
structure Action where
  destructive : Bool
  dryRunReviewed : Bool
  approved : Bool
deriving Repr

def mayExecute (a : Action) : Bool :=
  !a.destructive || (a.dryRunReviewed && a.approved)

theorem destructive_needs_review {a : Action}
    (hd : a.destructive = true) (h : mayExecute a = true) :
    a.dryRunReviewed = true ∧ a.approved = true := by
  unfold mayExecute at h
  simp [hd] at h
  exact h

theorem unreviewed_destructive_blocked {a : Action}
    (hd : a.destructive = true) (hr : a.dryRunReviewed = false) :
    mayExecute a = false := by
  unfold mayExecute
  simp [hd, hr]

/-- Refund guard: refunds never exceed the original payment. -/
def refundAllowed (paid requested : Nat) : Bool :=
  decide (requested ≤ paid)

theorem refund_never_exceeds_paid {paid requested : Nat}
    (h : refundAllowed paid requested = true) :
    requested ≤ paid :=
  of_decide_eq_true h

/-- Incident checklist: the incident can close only when every
    checklist item is done. -/
def allDone : List Bool → Bool
  | [] => true
  | b :: rest => b && allDone rest

theorem allDone_head {b : Bool} {rest : List Bool}
    (h : allDone (b :: rest) = true) : b = true := by
  simp [allDone] at h
  exact h.1

theorem allDone_tail {b : Bool} {rest : List Bool}
    (h : allDone (b :: rest) = true) : allDone rest = true := by
  simp [allDone] at h
  exact h.2

theorem unfinished_blocks_close {rest : List Bool} :
    allDone (false :: rest) = false := by
  simp [allDone]

end SellableAISuite
