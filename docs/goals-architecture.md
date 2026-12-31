# Goals: architecture

The single source of truth for the Goals module: what a goal is, how its progress is worked out,
how it stays in step with Targets, who may do what, and the API the app is built against.

| Phase | Scope |
|---|---|
| G-1 | Schema, feature control, backend module, Targets sync, scheduler, tests |
| G-2 | The screens (§11 is the contract they build on) |

---

## 1. What a goal is

A **target** answers "how much money, by when, and how much is that per day?". A **goal** answers the
question before it: "what do I want to get done, why, and what could stop me?". A goal may be measured
with money, with a number that is not money, or with a checklist.

Goals sit beside Targets as their own module. A target with no goal ("standalone") works exactly as it
did before Goals existed.

```
Workspace 1 ─── N Goal
Goal      1 ─── N GoalMilestone     steps and checkpoints          (deleted with the goal)
Goal      1 ─── N GoalCheckIn       changes in a METRIC goal       (deleted with the goal)
Goal      1 ─── N Target            targets.goal_id                (SET NULL: the target survives)
Goal      1 ─── 1 Target            goals.primary_target_id UNIQUE (SET NULL: the goal survives)
Goal      N ─── 1 Project           goals.linked_project_id        (SET NULL; needs PROJECTS_TASKS)
Goal      N ─── 1 User              assignee (SET NULL), created_by (RESTRICT)
```

`goals` and `targets` point at each other. Both sides are `ON DELETE SET NULL`, so no delete on either
side can take the other, or a target's recorded amounts, with it.

**Money is never stored on a goal.** A FINANCIAL goal has no amount column. The amount, the opening
amount and everything recorded live on its target(s), so there is one figure and nothing to reconcile.

### Categories

A category is whatever people call it: "Savings", "Real Estate", "School Fees". It is text in
`goals.category`, 1 to 60 characters, `Other` when nobody said. The app suggests some to start from (§11),
but nothing here limits a goal to them.

- **Tidied up on the way in.** Spaces around it go, and any run of white space inside becomes one space. The
  case it was typed in is kept.
- **Spelt one way across a workspace.** Categories are the same whatever their case. A goal that is put in a
  category another goal already has takes that goal's spelling, so "real estate" joins "Real Estate". A
  goal that is alone in its category can have the spelling corrected.
- **The seven fixed values from before** (`SAVINGS`, `PURCHASE`, `BUSINESS`, `HEALTH`, `LEARNING`,
  `PERSONAL`, `CUSTOM`) became "Savings", "Purchase", "Business", "Health", "Learning", "Personal" and "Other" in
  `0047_goal_custom_categories`. An app that has not been updated yet still sends them, so a category that
  is exactly one of those, in capitals, is read as its new name.
- **One of them means something.** A target made for a goal in "Business", however that is written, counts
  the books unless told otherwise (§3.1).

### Rules the database enforces

| Constraint | Rule |
|---|---|
| `goals_period_ordered` | `target_date` is empty or on/after `start_date` |
| `goals_financial_has_target_date` | a FINANCIAL goal has a `target_date` |
| `goals_metric_complete` | a METRIC goal has a unit, a start and a different target value |
| `goals_metric_direction_matches` | `INCREASE` exactly when the target value is above the start |
| `goals_archived_consistent` | `status = ARCHIVED` exactly when `archived_at` is set |
| `goal_milestones_threshold_valid` | `auto_threshold_percent` is empty or 1–100 |
| `goal_milestones_goal_id_auto_threshold_percent_key` | one checkpoint per percentage per goal |
| `goal_check_ins_value_positive` | a check-in's value is above zero |

---

## 2. The three ways to track

| Mode | For | Measured by | Creates a target |
|---|---|---|---|
| `FINANCIAL` | "Buy a 40M car", "Make 200M this year" | its linked target(s) | yes, in the same transaction |
| `METRIC` | "Read 24 books", "88 kg to 80 kg" | start value plus check-ins | no |
| `MILESTONE` | "Get a driving licence" | steps ticked, or marked complete | no |

### 2.1 What every goal reports

`progress` has the same shape in every mode:

```ts
interface GoalProgress {
    percent: number;           // 0–100, one decimal. Never 100 until it really is reached.
    pace: 'NOT_STARTED' | 'ON_TRACK' | 'AHEAD' | 'BEHIND' | 'COMPLETED';
    reached: boolean;          // measured at 100%
    daysLeft: number | null;   // today and the deadline both counted; 0 once it has passed; null without one
    overdue: boolean;          // the deadline passed and it is not finished
    financial: FinancialProgress | null;  // FINANCIAL with at least one target
    metric: MetricProgress | null;        // METRIC
}
```

`percent` is how far along it is. `pace` is whether that is enough by now. Closing a goal by hand
(`status: COMPLETED`) sets `pace` to `COMPLETED` but does not invent a percentage: a savings goal
closed at 60% still says 60%. The one exception is a MILESTONE goal, where being marked complete *is*
the measurement, so it reads 100%.

The pace is decided in this order, the same in every mode:

1. `COMPLETED`: 100% reached, or closed by hand.
2. `BEHIND`: the goal's own deadline has passed.
3. `NOT_STARTED`: the start date is still ahead.
4. The mode's own rule (below). A goal nothing has been done on yet is `NOT_STARTED` until it is late
   enough to be `BEHIND`.

### 2.2 FINANCIAL

Every figure comes from `TargetsService`, live, for each linked target.

- **Which targets count.** The ones that are not archived. If all of them are archived they all count,
  so a target tidied away after it was reached, or archived along with the goal, does not reset the
  goal to 0%.
- `amount` = sum of the amounts. `achieved` = sum of what has been achieved.
- `remaining` = sum of what each target still needs.
- `percent` = sum of achieved, **each capped at its own target's amount**, over the sum of the amounts.
  Raising twice what one target needed does not hide that another has nothing.
- `reached` = every counted target is reached.
- `startDate` / `endDate` = the earliest start and the latest end.
- **Pace** is per target, then the goal is as late as its latest target: `BEHIND` if any is; `AHEAD`
  only if every unfinished one is; otherwise `ON_TRACK`.
    - A target is behind on the same rule that sends its "behind pace" alert (`isBehindPace` in
      `target-progress.ts`): at least three tracked working days in, and at least 10% short of an even
      pace. The goal can never disagree with the alert.
    - It is ahead when it is at least 10% above where an even pace would be by tonight.
    - A target whose period ended short is behind.
- `neededPerDay` = sum, over unfinished targets with time left, of what remains over its working days
  left. `neededPerWeek` / `neededPerMonth` spread the same amount over calendar days (7 and 30), never
  more than what remains. Null when there is no time left.

A FINANCIAL goal **with no target left** (it was unlinked or deleted) has `financial: null`. It reads
100% if it had already been achieved, otherwise 0%, and the app offers "Add a financial target".

### 2.3 METRIC

`metricStartValue`, `metricTargetValue` and `metricUnit` set the scale. The direction follows from the
two values: 88 to 80 is `DECREASE`.

- A **check-in is a change, not a reading**: `kind` (`ADDITION` or `REDUCTION`) and a positive `value`,
  like an amount recorded on a target. `current = start + additions − reductions`, which is the same in
  whatever order they were recorded, so a backdated check-in can never overwrite a later one. A screen
  that asks "what do you weigh now?" sends the difference from `progress.metric.currentValue`.
- `percent` = `(current − start) / (target − start)`, clamped to 0–100. One formula for both directions,
  since both halves change sign together. Moving the wrong way is 0%, not a negative number.
- `remaining` = the distance still to go, 0 once passed.
- **Pace** needs a deadline. The even pace is a straight line over calendar days. Behind is at least 5
  points of the whole goal under where the line was at the end of yesterday; ahead is at least 5 points
  over where it will be tonight. Points of the whole rather than 10% of the expected amount, because
  numbers like books come in whole steps: on day two of a year nobody is behind for having read none.
- `neededPerDay` / `neededPerWeek` share what remains over the calendar days left, today included.
- Without a deadline: `NOT_STARTED` with nothing done, otherwise `ON_TRACK`.

### 2.4 MILESTONE

`percent` = steps ticked over all steps. With no steps it is 0% until the goal is marked complete.
Steps are uneven by nature, so there is no "ahead" and no daily pace; it is `BEHIND` only once the
deadline has passed.

### 2.5 Steps and checkpoints

A **milestone** is a step someone ticks. One with `autoThresholdPercent` is a **checkpoint**: it ticks
itself when the goal's progress gets there, on FINANCIAL and METRIC goals only.
`generate-quartiles` adds whichever of 25, 50, 75 and 100% are missing.

- A checkpoint ticked by progress has `completedById: null` and writes no audit row of its own; whatever
  moved the progress is what gets audited.
- A target can move without the goal being touched, so a read reports a checkpoint as `completed` as soon
  as the percentage is there. `completedAt` is stamped on the next write to the goal or the next hourly
  pass, and is null until then.
- **Once ticked it stays ticked** if later records take the figure back down (money withdrawn from
  savings): the point was reached. It is taken back, when it is no longer true, by whatever shows it was
  never reached or changes what was asked:

  | What happened | Taken back |
  |---|---|
  | An amount or a check-in is corrected or deleted, leaving less done than before | at once |
  | The goal's scale, or a linked target's amount, period or anything else it is measured by, is changed | at once |
  | A linked target is added, unlinked, deleted, archived or restored, and others are left live | at once |
  | A book entry is corrected or reversed, and every live target counts `MONEY_IN` | at the next hourly pass |

  Nothing else does. Editing a note or a date, correcting a record upwards, and sending a form back
  unchanged take nothing away. Neither does unlinking, deleting or archiving the last live target, which is
  tidying up and corrects nothing.
- Someone cannot tick a checkpoint by hand (`CHECKPOINT_AUTOMATIC`). They can untick one the goal is no
  longer at.

### 2.6 Achieved

`achievedAt` is stamped the first time a goal is at 100%, by a conditional update, so whichever of two
simultaneous requests (or replicas) wins, the news goes out once. It follows the same rule as
checkpoints: new records never take it back; correcting a record, or changing the goal, does if it is no
longer true, and reaching it again is news again. A change that leaves the goal at 100% leaves
`achievedAt` alone, so nobody is told twice.

Reaching 100% does **not** change `status`. Progress is measured and can move; closing a goal is a
person's decision.

---

## 3. Goal and target

### 3.1 Creating a FINANCIAL goal

One transaction creates the goal, its target (`goalId = goal.id`) and sets
`goal.primaryTargetId = target.id`. Everything `POST /targets` validates is validated by the same code,
inside the same transaction, so a refused target leaves nothing behind.

| Target field | Value |
|---|---|
| name, period, assignee, alerts | from the goal |
| `source` | `target.source`, else `BOOKS` for the category "Business" in any case, else `MANUAL` |
| amount, opening amount, working days, books, `metric`, `remindToRecord` | from `target` |
| `repeats` | always off: a goal ends |

`targetDate` is required (`TARGET_DATE_REQUIRED`), and the span is at most five years, like any target.

### 3.2 One-to-one sync

A goal and a target are **one-to-one** while the goal's `primaryTargetId` is its **only target that is
not archived**. While that holds, an edit to either is made to both, in one transaction:

| Goal | Target |
|---|---|
| `title` | `name` |
| `startDate` | period start |
| `targetDate` | period end |
| `target.amount`, `target.openingAmount`, `target.openingDate`, and for a target counted from the books `target.metric`, `target.cashbookIds` (accepted by `PATCH /goals/:id`) | the same |

- Only a field that actually changed is copied. Changing the title never touches the period.
- If either side refuses the change (a recorded amount would fall outside the new period, say) neither
  changes, and the caller gets the target's own error.
- With several live targets, or none, the goal's title and dates are its own, and nothing in `target` can
  be changed through the goal (`GOAL_NOT_ONE_TO_ONE`): it would not say which target.
- A change of books or of what counts measures the goal again at once: checkpoints it no longer reaches are
  taken back, and ones it now passes are ticked (§2.5).
- Alert settings are copied at creation only. The goal's switches are for goal news, the target's for pace
  alerts and reminders.

**Locks.** Every write that concerns both locks the goal row first, then the target row, on both routes:
editing, archiving, restoring or deleting a target, and correcting an amount recorded on it. Two people
editing the two ends at once wait for each other rather than deadlock. Recording a new amount locks only
the target, because it can never take anything back from the goal.

**Which books.** A `BOOKS` target counts the books named in `cashbooks`, or every book in the workspace when
there are none. Archiving or deleting a named book (books are only ever marked, never removed) leaves it on
the target, with its name and what it recorded, so a target can never widen to every book by itself. A
deleted book can stay when the target is edited; it cannot be added to one.

### 3.3 The same person

A goal and all its targets are always for the same person, or all for nobody. Otherwise someone who may
see only their own goals would read a business-wide target's totals through one.

- Changing a goal's assignee changes all its targets, in the same transaction.
- Changing a linked target's assignee from `/targets` moves the goal with it when it is the goal's only
  live target. With several it is refused (`TARGET_LINKED_TO_GOAL`): change it on the goal.
- A target for someone else cannot be linked (`ASSIGNEE_MISMATCH`). It is not changed silently, because
  who a book target is for decides which entries it counts.

### 3.4 Several targets, and upgrading

`POST /goals/:id/targets` links an existing standalone target or creates one.

- The first target on a METRIC or MILESTONE goal **upgrades** it: `trackingMode` becomes `FINANCIAL`. Its
  steps, metric values and check-ins are kept.
- If the goal has no other live target, the new one becomes its `primaryTargetId`, and the goal's deadline
  becomes the target's end. The start only moves if the target starts earlier.
- A target already on another goal is refused (`TARGET_ALREADY_LINKED`). Linking one already on this goal
  changes nothing and succeeds.
- To go back, unlink the target(s), then `PATCH { trackingMode: 'METRIC' | 'MILESTONE' }`. It is refused
  while any target is linked (`GOAL_HAS_TARGETS`).

**Unlinking** sets `goalId` to null, clears `primaryTargetId` if it was that one, and leaves the target as
it was. No other target is promoted: the ones left keep their own names and dates.

**Repeating targets.** Only the period that was linked belongs to the goal. The next period starts
standalone; otherwise a monthly target would keep adding to what the goal asks for.

### 3.5 Archiving, restoring and deleting

`linkedTargetsAction` says what happens to the targets. It defaults to `KEEP_UNLINKED`.

| | `KEEP_UNLINKED` | `ARCHIVE_TARGETS` |
|---|---|---|
| **Archive** | targets unlinked, otherwise untouched | live targets archived, still linked |
| **Delete** | targets unlinked, otherwise untouched | live targets archived, then unlinked |

**Deleting a goal never deletes a target or anything recorded on it**, whichever is chosen. The goal's own
steps and check-ins go with it.

Restoring brings back the status the goal had. With `restoreLinkedTargets: true` it also restores the
targets that were archived *with* it, recognised by sharing its `archivedAt`; one somebody had archived
earlier stays archived.

After `KEEP_UNLINKED` an archived goal has no targets, so it no longer knows how far it got (unless it had
been achieved). The app should offer `ARCHIVE_TARGETS` when the figures matter.

Deleting a *target* from `/targets` leaves the goal, with `primaryTargetId` cleared by the foreign key.

---

## 4. Who may do what

The same rules as Targets, on the same two permissions.

| Action | Who |
|---|---|
| See every goal | `ACCESS_ALL_CASHBOOKS` |
| See a goal | the person it is assigned to |
| Create, change, archive, restore, delete, link and unlink targets | `MANAGE_TARGETS` |
| Add, rename, reorder and delete milestones | `MANAGE_TARGETS` |
| Tick and untick a milestone | the assignee, or `MANAGE_TARGETS` |
| Record a check-in | the assignee, or `MANAGE_TARGETS` |
| Change or delete a check-in | whoever recorded it while they can still record, or `MANAGE_TARGETS` |

- A goal that does not exist, is in another workspace, or is not yours to see all answer the same `404`.
- A list filter never widens what someone sees. Nor does the list of `categories` that comes with it: a
  category that only other people's goals are in is not mentioned.
- A personal workspace has one person, so its goals have no assignee (`INVALID_ASSIGNEE`).

---

## 5. Feature control

`GOALS` is a top-level module with the same settings as `TARGETS`: `SELF_SERVE`, `PUBLISHED`, allowed and
on by default for personal and business workspaces, no dependencies. A platform default is locked ON, so a
workspace cannot switch it off; the platform can withdraw it
([feature control](feature-control-architecture.md) §2.5).

| Feature | Checked | When it is off |
|---|---|---|
| `GOALS` | every route, and the hourly pass | `403 FEATURE_DISABLED` (`404` when withdrawn quietly); no notifications; `goal` is null on targets |
| `TARGETS` | creating a FINANCIAL goal, adding a target, changing an amount through the goal | `403 FEATURE_DISABLED`. METRIC and MILESTONE goals, and everything else on a FINANCIAL one, still work |
| `PROJECTS_TASKS` | setting `linkedProjectId` | `403 FEATURE_DISABLED`; `linkedProject` and `linkedProjectId` are null on reads. The link is kept and comes back with the module |

A linked project is also null for someone who may not open that project (not a member of it, and without
`MANAGE_PROJECTS`). Removing a link (`linkedProjectId: null`) always works.

---

## 6. API

Everything is under `/api/v1/workspaces/:workspaceId/goals`, takes a signed-in member of the workspace, and
answers `{ success, message, data }`. Amounts and metric values are decimal strings; dates are `yyyy-mm-dd`
in the workspace's timezone.

| Method and path | Body or query | Success |
|---|---|---|
| `GET /` | `status`, `category`, `trackingMode`, `assignee`, `cashbookId`, `limit` | `200` `{ data: GoalSummary[], today, canManage, categories: string[] }` |
| `POST /` | `CreateGoal` | `201` `GoalDetail` |
| `GET /:goalId` | | `200` `GoalDetail` |
| `PATCH /:goalId` | `UpdateGoal` | `200` `GoalDetail` |
| `POST /:goalId/archive` | `{ linkedTargetsAction? }` | `200` `GoalDetail` |
| `POST /:goalId/restore` | `{ restoreLinkedTargets? }` | `200` `GoalDetail` |
| `DELETE /:goalId` | `{ linkedTargetsAction? }` | `200` |
| `POST /:goalId/targets` | `{ existingTargetId }` or `{ target }` | `201` `GoalDetail` |
| `DELETE /:goalId/targets/:targetId` | | `200` `GoalDetail` |
| `POST /:goalId/milestones` | `{ title, autoThresholdPercent? }` | `201` `Milestone` |
| `POST /:goalId/milestones/generate-quartiles` | | `200` `Milestone[]` (all of them) |
| `PATCH /:goalId/milestones/:milestoneId` | `{ title?, completed?, sortOrder? }` | `200` `Milestone` |
| `DELETE /:goalId/milestones/:milestoneId` | | `200` |
| `GET /:goalId/check-ins` | `limit` (50, max 200), `cursor` | `200` `{ data: CheckIn[], nextCursor }` |
| `POST /:goalId/check-ins` | `{ date, kind?, value, note? }` | `201` `CheckIn` |
| `PATCH /:goalId/check-ins/:checkInId` | any of the same | `200` `CheckIn` |
| `DELETE /:goalId/check-ins/:checkInId` | | `200` |

Archiving an archived goal, and restoring one that is not, succeed and change nothing.

### 6.1 List filters

- `status`: `active` (default), `paused`, `completed`, `archived`, `all` (including archived).
- `category`: goals in this category, whatever its case. Any text of 1 to 60 characters, tidied up like the
  category of a goal (§1).
- `trackingMode`: one value of the enum.
- `assignee`: `me`, `business` (nobody's), or a user id.
- `cashbookId`: only money goals counted from the books. `all_books` for those with a target that counts
  every book, or a book's id for those with a target that names it. Only live targets are looked at, except on
  an archived goal, whose targets may have been archived with it. An id that isn't one of the workspace's
  books matches nothing. `GET /targets` takes the same filter for its own list.
- `limit`: 1–100, default 50. The viewer's own goals come first, then the soonest deadline; the ones with
  no deadline are last.

`categories` in the answer is what the category filter offers: every category among the goals the viewer may
see, whatever their status and whatever the filters, so changing tabs never loses one. Each is there once
whatever its case, in alphabetical order.

### 6.2 Requests

```ts
interface CreateGoal {
    title: string;                       // 1–120, the same limit as a target's name
    trackingMode: 'FINANCIAL' | 'METRIC' | 'MILESTONE';
    category?: string;                   // 1–60, "Other"; §1
    description?: string | null;         // 2,000
    startDate?: string;                  // today
    targetDate?: string | null;          // required for FINANCIAL
    why?: string | null;                 // 1,000 each
    obstacle?: string | null;
    obstaclePlan?: string | null;
    assigneeId?: string | null;
    linkedProjectId?: string | null;
    alertsEnabled?: boolean;             // true
    emailAlerts?: boolean;               // false

    milestones?: string[];               // up to 50 steps, any mode
    autoGenerateQuartiles?: boolean;     // FINANCIAL and METRIC

    // METRIC only
    metricUnit?: string;                 // 1–40, "books", "kg"
    metricStartValue?: string;           // "0"
    metricTargetValue?: string;
    metricDirection?: 'INCREASE' | 'DECREASE';  // worked out; refused if it contradicts the values

    // FINANCIAL only
    target?: {
        amount: string;
        source?: 'BOOKS' | 'MANUAL';     // §3.1
        metric?: 'MONEY_IN' | 'NET';     // books only
        workingDays?: number[];          // every day
        cashbookIds?: string[];          // books only; every book
        openingAmount?: string;
        openingDate?: string;
        remindToRecord?: boolean;        // hand-recorded only
    };
}

interface UpdateGoal {                   // at least one field
    title?; description?; category?; startDate?; targetDate?; why?; obstacle?; obstaclePlan?;
    assigneeId?; linkedProjectId?; alertsEnabled?; emailAlerts?;
    status?: 'ACTIVE' | 'PAUSED' | 'COMPLETED';
    trackingMode?: 'METRIC' | 'MILESTONE';                   // only with no target linked
    metricUnit?; metricStartValue?; metricTargetValue?; metricDirection?;
    target?: {                                               // one-to-one only
        amount?: string; openingAmount?: string; openingDate?: string;
        metric?: 'MONEY_IN' | 'NET';                         // books only
        cashbookIds?: string[];                              // books only; [] is every book
    };
}

// POST /:goalId/targets
type AddTarget =
    | { existingTargetId: string }
    | { target: CreateGoal['target'] & { name?: string; startDate?: string; endDate?: string } };
    // name: the goal's title. startDate: today, or the goal's start if later. endDate: the goal's targetDate.
```

### 6.3 Responses

```ts
interface GoalSummary {
    id; workspaceId; title; description; category; trackingMode; status;
    startDate: string; targetDate: string | null;
    why; obstacle; obstaclePlan;
    metricUnit; metricStartValue; metricTargetValue;         // null unless they were ever set
    metricDirection: 'INCREASE' | 'DECREASE' | null;
    assignee: Person | null; createdBy: Person; isMine: boolean;
    alertsEnabled; emailAlerts; achievedAt; archivedAt; createdAt; updatedAt;
    canManage: boolean;                                      // MANAGE_TARGETS
    canRecord: boolean;                                      // may tick steps and check in; false when archived
    primaryTargetId: string | null;
    isOneToOne: boolean;                                     // §3.2 applies: the target can be edited here
    progress: GoalProgress;
    milestoneCounts: { total: number; completed: number };
    linkedTargets: LinkedTarget[];
    linkedProjectId: string | null;                          // null whenever linkedProject is
    linkedProject: { id; name; status; tasks: { total: number; done: number } } | null;
}

interface LinkedTarget {
    id; name; source; currency; amount; achieved; remaining; percent; status;
    metric: 'MONEY_IN' | 'NET';
    cashbooks: Array<{ id: string; name: string }>;          // empty: every book, or not counted from the books
    startDate; endDate; archivedAt; isPrimary: boolean;
}

interface GoalDetail extends Omit<GoalSummary, 'linkedTargets'> {
    today: string;
    milestones: Milestone[];
    checkIns: CheckIn[];                 // the latest 50
    checkInsNextCursor: string | null;   // pass to GET /check-ins for more
    linkedTargets: Array<TargetDetail & { isPrimary: boolean }>;  // as GET /targets/:id, daily series included
}

interface FinancialProgress {
    currency; amount; achieved; remaining;
    startDate; endDate;
    neededPerDay: string | null; neededPerWeek: string | null; neededPerMonth: string | null;
    targetCount: number;                 // how many are being counted
}

interface MetricProgress {
    unit; direction; startValue; targetValue; currentValue; remaining;
    expectedValue: string | null;        // where an even pace was at the end of yesterday; null without a deadline
    neededPerDay: string | null; neededPerWeek: string | null;
}

interface Milestone { id; title; sortOrder; autoThresholdPercent; completed: boolean; completedAt; completedBy: Person | null }
interface CheckIn { id; date; kind; value; note; recordedBy: Person; createdAt; updatedAt; canEdit: boolean }
```

`GET /targets` and `GET /targets/:id` gain one field, `goal: { id, title, category } | null`,
with the category as the goal has it.

`sortOrder` in a milestone `PATCH` is the position to move it to, from 0. The others close up around it.

### 6.4 Errors

| Status | Code | When |
|---|---|---|
| 400 | `VALIDATION_ERROR` | the body or query is malformed, or a FINANCIAL goal has no `target`; `errors` names each field |
| 400 | `TARGET_DATE_REQUIRED` | a FINANCIAL goal without a deadline |
| 400 | `INVALID_PERIOD` | the end is before the start, or a target over five years |
| 400 | `INVALID_MODE_FIELD` | a field that belongs to another tracking mode, such as `target` on a METRIC goal |
| 400 | `INVALID_METRIC` | no unit or target value, start equals target, or a contradicting direction |
| 400 | `INVALID_ASSIGNEE` | not a member, or anyone in a personal workspace |
| 400 | `GOAL_ARCHIVED` | any change to an archived goal but restoring or deleting it |
| 400 | `GOAL_NOT_ONE_TO_ONE` | an amount changed through a FINANCIAL goal with several live targets, or none; the message says which, and what to do instead |
| 400 | `GOAL_HAS_TARGETS` | `trackingMode` changed while a target is linked |
| 400 | `ASSIGNEE_MISMATCH` | linking a target that is for someone else |
| 400 | `CURRENCY_MISMATCH` | linking a target in another currency than the goal's others |
| 400 | `TARGET_ARCHIVED` | linking an archived target |
| 400 | `TARGET_LINKED_TO_GOAL` | (`/targets`) changing who one of a goal's several targets is for |
| 400 | `LIMIT_REACHED` | more than 20 targets or 100 milestones on a goal |
| 400 | `CHECKPOINT_AUTOMATIC` | ticking a checkpoint by hand, or unticking one the goal is still at |
| 400 | `NOT_METRIC_GOAL` | a check-in on another kind of goal |
| 400 | `INVALID_RECORD_DATE` | a check-in before the goal starts, or in the future |
| 400 | `RECORDS_OUTSIDE_PERIOD` | a new start date would leave check-ins (or a target's records) outside |
| 400 | `METRIC_BELOW_ZERO` | reductions would take the value below zero |
| 400 | *(any target code)* | a target refused what the goal asked of it, for example `INVALID_OPENING` |
| 403 | `FEATURE_DISABLED` | §5 |
| 403 | `AUTHORIZATION_ERROR` | a member without the permission |
| 404 | `NOT_FOUND` | the goal, target, project, milestone or check-in is not there, or not theirs to see |
| 409 | `TARGET_ALREADY_LINKED` | the target belongs to another goal |
| 409 | `CHECKPOINT_EXISTS` | there is already a checkpoint at that percentage |
| 409 | `CONFLICT` | (`/targets`) the target was linked to a goal while it was being changed; try again |

### 6.5 Audit

`GOAL_CREATED`, `GOAL_UPDATED`, `GOAL_ARCHIVED`, `GOAL_RESTORED`, `GOAL_DELETED`, `GOAL_TARGET_LINKED`,
`GOAL_TARGET_UNLINKED`, `GOAL_MILESTONE_CREATED`, `GOAL_MILESTONE_UPDATED`, `GOAL_MILESTONE_DELETED`,
`GOAL_CHECK_IN_RECORDED`, `GOAL_CHECK_IN_UPDATED`, `GOAL_CHECK_IN_DELETED`. A change that reaches a target
also writes that target's own row (`TARGET_CREATED`, `TARGET_UPDATED`, `TARGET_ARCHIVED`,
`TARGET_RESTORED`), so its history is complete on its own.

---

## 7. Notifications

| Type | When | `groupKey` |
|---|---|---|
| `GOAL_ACHIEVED` | a goal gets to 100% and `achievedAt` was empty | `goal:{id}:achieved` |
| `GOAL_DEADLINE_SOON` | an active, unfinished goal that has started is due within 7 days, today included | `goal:{id}:deadline:{targetDate}` |

- `entityType` is `GOAL`, `entityId` the goal. `emailAlerts` also sends an email.
- **Who hears.** Achieved: the assignee and whoever set the goal; for a goal with no assignee, whoever set
  it and the workspace owner. Deadline: the assignee only, or the same two. Only people still in the
  workspace, each once.
- `alertsEnabled: false` sends nothing. `achievedAt` is still stamped, so switching alerts on later does not
  bring old news. A deadline is not claimed while alerts are off, so switching them on before it passes still
  brings the reminder.
- **Once only.** `achievedAt` and `deadlineSoonNotifiedAt` are claimed with a conditional update before
  anything is sent, so several replicas are safe, and the worker upserts on `(userId, type, groupKey)`, so
  a retried job is too. Moving the deadline clears `deadlineSoonNotifiedAt`, and the new date makes a new
  key.
- Behind-pace alerts and evening reminders belong to the target and stay in `targetsScheduler`. Goals never
  repeat them. Reaching a one-to-one target sends both "Target reached" and "Goal achieved".

### The hourly pass (`src/jobs/goalsScheduler.ts`)

Runs beside `targetsScheduler`, for active workspaces where `GOALS` is on, with each workspace's own local
date:

1. FINANCIAL goals whose targets moved since: tick checkpoints, stamp and announce `achievedAt`. METRIC and
   MILESTONE goals only move through this module, which does this in the same transaction as the change.
   When every live target counts money in from the books, also take back what is no longer true (§2.5): the
   books don't say when an entry is corrected, but that figure falls for no other reason.
2. Deadlines within 7 days.

Paused, completed and archived goals are skipped. One goal failing is logged and does not stop the rest.

---

## 8. Other places goals appear

- **Account deletion** archives goals assigned to that person in other people's workspaces at the same moment
  as their targets, so restoring the goal can bring them back together.
- **Workspace deletion** removes goals with the workspace, like everything carrying a `workspace_id`.
- **Switching modules off**: a workspace that already has goals counts as using `GOALS`
  (`FEATURE_DATA_PRESENCE`).

---

## 9. Code map

| File | What is in it |
|---|---|
| `prisma/migrations/0046_goals/migration.sql` | tables, constraints, notification types, the `GOALS` row |
| `prisma/migrations/0047_goal_custom_categories/migration.sql` | categories from seven fixed values to any text, and their index |
| `src/modules/goals/goal-pace.ts` | every calculation in §2; pure, no database |
| `src/modules/goals/goals.dto.ts` | the request bodies and queries in §6 |
| `src/modules/goals/goals.service.ts` | the rules in §2.5–§4 and §7 |
| `src/modules/goals/goal-target-link.ts` | the locks and the target-to-goal half of the sync, used by both modules |
| `src/modules/targets/targets.service.ts` | `createWithin`, `updateWithin` and `linkedTo`, which take the caller's transaction |
| `src/modules/targets/assignee.ts` | who a target or a goal may be for |
| `src/modules/notifications/alert-recipients.ts` | who hears about a target or a goal |
| `src/jobs/goalsScheduler.ts` | the hourly pass |
| `src/modules/goals/goal-pace.unit.test.ts` | §2, without a database |
| `src/test/goals/goals.integration.test.ts` | the behaviour in this document, against Postgres |
| `src/test/goals/categories-migration.test.ts` | goals from `0046` through `0047` |

---

## 10. Limits worth knowing

- Progress is worked out on every read, one query per linked target, as `/targets` does. The list is capped
  at 100 goals.
- A goal reached through its target is announced within the hour, like "Target reached". The page itself is
  right immediately.
- With a target that counts what is left after costs (`NET`), or amounts recorded by hand beside the books,
  a lower figure can be real spending. A corrected book entry then takes nothing back from the goal by
  itself; changing the goal or its target asks again.
- Two goals saved at the same moment can each bring their own spelling of a new category. They are listed as
  one and found together; the older goal's spelling is the one shown and reused.
- A goal archived with `KEEP_UNLINKED` before it was achieved shows 0% (§3.5).
- After an upgrade a goal is measured by money only; its old metric values and check-ins are kept but not
  counted.

---

## 11. Contract for the screens (G-2)

Built with the app's existing Vega design system. Every screen and badge sits behind `GOALS`.

**Navigation.** "Goals" is a top-level item beside "Targets". Routes `/goals` and `/goals/:id`.

**The wizard** (one question per screen, back always available, nothing saved until the end):

1. *What do you want to get done?* Title and category. The category is a text field with suggestions under it
   to tap: the workspace's own `categories` first, then the starters Savings, Purchase, Business, Health,
   Learning and Personal that are not among them. Typing something new is always allowed.
2. *How will you know?* Three cards, with one preselected by the rules below: an amount of money, a number,
   or a list of steps.
3. The details of that choice. Money: amount, already have, and whether it is recorded by hand or counted
   from the books, and then from which. Number: unit, where you are, where you want to be. Steps: add them.
4. *By when?* Required for money, optional otherwise.
5. *Why does it matter, and what could get in the way?* Optional: `why`, `obstacle`, `obstaclePlan`.
6. Review, with the pace it implies, and "Add checkpoints at 25, 50, 75 and 100%" for money and numbers.

**Guessing the mode from the title** happens on the device, with plain rules and no request. It only
preselects; the person can always change it.

| In the title | Suggest |
|---|---|
| a currency code or symbol, or "save", "buy", "pay off", "raise", "earn", "sales", "revenue" | `FINANCIAL` (Purchase, Savings or Business), and fill in the amount ("40M", "2.5m", "500k", "1,200,000") |
| a number and a unit: "read 24 books", "lose 8 kg", "run 100 km" | `METRIC` (Learning, Health), and fill in the unit and target. "Lose" and "reduce" ask for the starting value |
| anything else | `MILESTONE` |

It also suggests one of the starter categories, until the person taps or types one: from then on theirs
stays, whatever becomes of the title.

Hide the money card when `TARGETS` is off, and the project picker when `PROJECTS_TASKS` is.

**Showing a category.** It is shown as it is written. The starters and "Other" have an icon each, whatever
their case; anything else has a neutral tag icon.

**`/goals`**: tabs for Active, Paused, Completed and Archived; a category filter offering the `categories` in
the answer, and the one being filtered by; cards with title, percent, pace, days left and the one next
thing to do. A goal at 100% that is still active offers "Mark complete".

**`/goals/:id`**: the progress for its mode; steps; check-ins (METRIC) or its targets with their charts
(FINANCIAL); why and obstacle; the linked project. Actions follow `canManage` and `canRecord`. Edit the
amount, and for a target counted from the books which ones and what counts, here only when `isOneToOne`;
otherwise link to the target. METRIC and MILESTONE goals offer "Add
financial target".

**Archive and delete** ask what to do with linked targets when there are any, and say that recorded amounts
are kept either way.

**Targets** show a badge with `goal.title` linking to the goal. **The dashboard** shows a strip of up to
three active goals: the viewer's own, soonest deadline first.

**Notifications** with `entityType: GOAL` open `/goals/{entityId}`.
