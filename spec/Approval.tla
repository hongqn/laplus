---------------------------- MODULE Approval ----------------------------
(***************************************************************************)
(* One write request through laplus, against the clock.                    *)
(*                                                                         *)
(* The agent's Bash call waits at most AgentTimeout, and the agent (or the *)
(* person driving it) may also give up at any moment. The daemon asks for  *)
(* Touch ID, falls back to the phone, then runs `op`. Time is counted in   *)
(* ticks of 10 seconds.                                                    *)
(*                                                                         *)
(* Properties:                                                             *)
(*   NoOrphanWrite: a write never starts after its caller has gone. The    *)
(*     agent cannot see the result, and an agent that retries writes twice.*)
(*   CallerNeverTimesOut: the daemon always answers before the agent's     *)
(*     own timeout, so the agent gets laplus's message, not a dead call.   *)
(*                                                                         *)
(* Current.cfg is laplus before the fix (both properties fail); Fixed.cfg  *)
(* is the configuration the code implements (both hold).                   *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    AgentTimeout,     \* the agent's Bash call gives up after this
    TouchIdTimeout,   \* Touch ID dialog left unanswered
    PhoneTimeout,     \* phone request left unanswered
    OpMax,            \* longest `op` run (LAPLUS_OP_TIMEOUT)
    ApprovalBudget,   \* 0: none; else the approval as a whole ends by then
    CheckCaller       \* TRUE: an approved write whose caller is gone is dropped

VARIABLES
    now,         \* ticks since the request arrived
    caller,      \* "waiting" | "left" (gave up early) | "timedout" | "answered"
    phase,       \* where the daemon is
    phoneFrom,   \* when the phone was asked
    opFrom,      \* when op started
    orphan       \* a write started while the caller was gone

vars == <<now, caller, phase, phoneFrom, opFrom, orphan>>

Final == {"done", "denied", "dropped"}

Min(a, b) == IF a < b THEN a ELSE b
Budgeted(t) == IF ApprovalBudget = 0 THEN t ELSE Min(t, ApprovalBudget)
TouchIdDeadline == Budgeted(TouchIdTimeout)
PhoneDeadline == Budgeted(phoneFrom + PhoneTimeout)

Answer == IF caller = "waiting" THEN "answered" ELSE caller

Init ==
    /\ now = 0
    /\ caller = "waiting"
    /\ phase = "touchid"
    /\ phoneFrom = 0
    /\ opFrom = 0
    /\ orphan = FALSE

(* Time passes, but never past a deadline the daemon must act on. *)
Tick ==
    /\ phase \notin Final
    /\ phase = "touchid" => now < TouchIdDeadline
    /\ phase = "phone" => now < PhoneDeadline
    /\ phase = "running" => now < opFrom + OpMax
    /\ phase # "approved"
    /\ now' = now + 1
    /\ caller' = IF caller = "waiting" /\ now' >= AgentTimeout THEN "timedout" ELSE caller
    /\ UNCHANGED <<phase, phoneFrom, opFrom, orphan>>

(* The agent is interrupted, or its tool call cancelled. *)
Leave ==
    /\ caller = "waiting"
    /\ caller' = "left"
    /\ UNCHANGED <<now, phase, phoneFrom, opFrom, orphan>>

Approve ==
    /\ phase \in {"touchid", "phone"}
    /\ phase' = "approved"
    /\ UNCHANGED <<now, caller, phoneFrom, opFrom, orphan>>

Deny ==
    /\ phase \in {"touchid", "phone"}
    /\ phase' = "denied"
    /\ caller' = Answer
    /\ UNCHANGED <<now, phoneFrom, opFrom, orphan>>

TouchIdUnanswered ==
    /\ phase = "touchid"
    /\ now >= TouchIdDeadline
    /\ IF ApprovalBudget # 0 /\ now >= ApprovalBudget
         THEN /\ phase' = "denied" /\ caller' = Answer
         ELSE /\ phase' = "phone" /\ UNCHANGED caller
    /\ phoneFrom' = now
    /\ UNCHANGED <<now, opFrom, orphan>>

PhoneUnanswered ==
    /\ phase = "phone"
    /\ now >= PhoneDeadline
    /\ phase' = "denied"
    /\ caller' = Answer
    /\ UNCHANGED <<now, phoneFrom, opFrom, orphan>>

Run ==
    /\ phase = "approved"
    /\ IF CheckCaller /\ caller # "waiting"
         THEN /\ phase' = "dropped" /\ UNCHANGED <<opFrom, orphan>>
         ELSE /\ phase' = "running"
              /\ opFrom' = now
              /\ orphan' = (orphan \/ caller # "waiting")
    /\ UNCHANGED <<now, caller, phoneFrom>>

OpFinishes ==
    /\ phase = "running"
    /\ phase' = "done"
    /\ caller' = Answer
    /\ UNCHANGED <<now, phoneFrom, opFrom, orphan>>

Done ==
    /\ phase \in Final
    /\ UNCHANGED vars

Next ==
    Tick \/ Leave \/ Approve \/ Deny \/ TouchIdUnanswered \/ PhoneUnanswered
    \/ Run \/ OpFinishes \/ Done

Spec == Init /\ [][Next]_vars

NoOrphanWrite == ~orphan
CallerNeverTimesOut == caller # "timedout"

TypeOK ==
    /\ now \in Nat
    /\ caller \in {"waiting", "left", "timedout", "answered"}
    /\ phase \in {"touchid", "phone", "approved", "running"} \cup Final
=============================================================================
