---- MODULE RunLifecycle ----
\* BEDROCK Fase 0. STATUS: DRAFT. TLC dijalankan di CI (workflow tlc) pada model terbatas; lihat RunLifecycle.cfg.
\* Memodelkan: I3 (admission), I4/I5 (satu run satu VM, terminal),
\* I6 (ledger append-only), I10 (crash lalu recovery), I11.
\* TIDAK dimodelkan di sini (bukan sifat protokol): I1, I2, I7, I8, I9.
EXTENDS Naturals, Sequences

CONSTANTS Runs, MaxCrashes
VARIABLES state, cert, certEpoch, vm, log, up, epoch, crashes
vars == <<state, cert, certEpoch, vm, log, up, epoch, crashes>>

Live == {"ADMITTED", "RUNNING"}
Evs  == {"REJECT", "ADMIT", "START", "DESTROY", "RECOVER"}
ValidLogs == { <<"REJECT">>,
               <<"ADMIT","START","DESTROY">>, <<"ADMIT","DESTROY">>,
               <<"ADMIT","START","RECOVER">>, <<"ADMIT","RECOVER">> }

Prefix(s, t) == Len(s) <= Len(t) /\ SubSeq(t, 1, Len(s)) = s
LastIs(r, e) == Len(log[r]) > 0 /\ log[r][Len(log[r])] = e
AppendLog(r, e) == log' = [log EXCEPT ![r] = Append(@, e)]

Init ==
  /\ state = [r \in Runs |-> "NEW"]
  /\ cert = [r \in Runs |-> "NONE"]
  /\ certEpoch = [r \in Runs |-> 0]
  /\ vm = [r \in Runs |-> FALSE]
  /\ log = [r \in Runs |-> <<>>]
  /\ up = TRUE
  /\ epoch = 0
  /\ crashes = 0

\* Verifier mengeluarkan sertifikat; hasilnya bisa VALID/INVALID/UNKNOWN.
Issue(r) ==
  /\ up /\ state[r] = "NEW"
  /\ (cert[r] = "NONE" \/ certEpoch[r] # epoch)
  /\ \E v \in {"VALID", "INVALID", "UNKNOWN"} : cert' = [cert EXCEPT ![r] = v]
  /\ certEpoch' = [certEpoch EXCEPT ![r] = epoch]
  /\ UNCHANGED <<state, vm, log, up, epoch, crashes>>

\* INVALID atau UNKNOWN = ditolak, VM tidak pernah dibuat.
Reject(r) ==
  /\ up /\ state[r] = "NEW"
  /\ cert[r] \in {"INVALID", "UNKNOWN"}
  /\ state' = [state EXCEPT ![r] = "DESTROYED"]
  /\ AppendLog(r, "REJECT")
  /\ UNCHANGED <<cert, certEpoch, vm, up, epoch, crashes>>

\* Admit hanya dengan sertifikat VALID dari epoch Monitor yang sekarang.
Admit(r) ==
  /\ up /\ state[r] = "NEW"
  /\ cert[r] = "VALID" /\ certEpoch[r] = epoch
  /\ state' = [state EXCEPT ![r] = "ADMITTED"]
  /\ vm' = [vm EXCEPT ![r] = TRUE]
  /\ AppendLog(r, "ADMIT")
  /\ UNCHANGED <<cert, certEpoch, up, epoch, crashes>>

Start(r) ==
  /\ up /\ state[r] = "ADMITTED" /\ vm[r]
  /\ state' = [state EXCEPT ![r] = "RUNNING"]
  /\ AppendLog(r, "START")
  /\ UNCHANGED <<cert, certEpoch, vm, up, epoch, crashes>>

\* VM mati kapan saja (batas habis, crash VM, operator), juga saat Monitor down.
KillVM(r) ==
  /\ vm[r] /\ state[r] \in Live
  /\ vm' = [vm EXCEPT ![r] = FALSE]
  /\ UNCHANGED <<state, cert, certEpoch, log, up, epoch, crashes>>

\* Selesai hanya jika VM sudah benar-benar mati.
FinalizeDestroy(r) ==
  /\ up /\ state[r] \in Live /\ ~vm[r]
  /\ state' = [state EXCEPT ![r] = "DESTROYED"]
  /\ AppendLog(r, "DESTROY")
  /\ UNCHANGED <<cert, certEpoch, vm, up, epoch, crashes>>

\* Recovery setelah crash: run yang ambigu dihancurkan, TIDAK dilanjutkan.
RecoverRun(r) ==
  /\ ~up /\ state[r] \in Live /\ ~vm[r]
  /\ state' = [state EXCEPT ![r] = "DESTROYED"]
  /\ AppendLog(r, "RECOVER")
  /\ UNCHANGED <<cert, certEpoch, vm, up, epoch, crashes>>

Crash ==
  /\ up /\ crashes < MaxCrashes
  /\ up' = FALSE /\ crashes' = crashes + 1
  /\ UNCHANGED <<state, cert, certEpoch, vm, log, epoch>>

\* Monitor hidup lagi hanya jika tidak ada run ambigu. Epoch naik.
Resume ==
  /\ ~up
  /\ \A r \in Runs : state[r] \notin Live
  /\ up' = TRUE /\ epoch' = epoch + 1
  /\ UNCHANGED <<state, cert, certEpoch, vm, log, crashes>>

Next == (\E r \in Runs : Issue(r) \/ Reject(r) \/ Admit(r) \/ Start(r)
           \/ KillVM(r) \/ FinalizeDestroy(r) \/ RecoverRun(r))
        \/ Crash \/ Resume

Spec == Init /\ [][Next]_vars

\* ---------- Invarian (state) ----------
TypeOK ==
  /\ state \in [Runs -> {"NEW", "ADMITTED", "RUNNING", "DESTROYED"}]
  /\ cert \in [Runs -> {"NONE", "VALID", "INVALID", "UNKNOWN"}]
  /\ vm \in [Runs -> BOOLEAN]
  /\ up \in BOOLEAN
  /\ \A r \in Runs : Len(log[r]) <= 3 /\ \A i \in 1..Len(log[r]) : log[r][i] \in Evs

AdmissionRequiresValidCert == \A r \in Runs : state[r] \in Live => cert[r] = "VALID"
NoOrphanVM == \A r \in Runs : vm[r] => state[r] \in Live
StateLogConsistent == \A r \in Runs :
  /\ state[r] = "NEW" => log[r] = <<>>
  /\ state[r] = "ADMITTED" => log[r] = <<"ADMIT">>
  /\ state[r] = "RUNNING" => LastIs(r, "START")
  /\ state[r] = "DESTROYED" =>
       (LastIs(r, "DESTROY") \/ LastIs(r, "RECOVER") \/ LastIs(r, "REJECT"))
LedgerWellFormed == \A r \in Runs : \E t \in ValidLogs : Prefix(log[r], t)

\* ---------- Properti (antar-langkah) ----------
AdmitFresh == [][ \A r \in Runs :
  (state[r] = "NEW" /\ state'[r] = "ADMITTED")
    => (up /\ cert[r] = "VALID" /\ certEpoch[r] = epoch) ]_vars
Terminal == [][ \A r \in Runs :
  state[r] = "DESTROYED" => state'[r] = "DESTROYED" ]_vars
AppendOnly == [][ \A r \in Runs : Prefix(log[r], log'[r]) ]_vars
NoResumeWithAmbiguous == [][ (~up /\ up') =>
  \A r \in Runs : state[r] \notin Live ]_vars
====