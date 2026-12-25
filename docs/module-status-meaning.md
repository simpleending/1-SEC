# What module status means

A module name, an enabled setting, an input receipt and a hosted event count answer different questions. None alone tells you that the module ran as expected or that the system is safe.

## Read the scope before the value

| View | A reported value means | It does not establish |
|---|---|---|
| Built-in module catalog | This module is listed in the program's catalog. A filtered catalog lists fewer entries. | A live engine has registered, enabled or executed it. |
| Module configuration | Effective configuration says enabled or disabled; defaults may apply when a configuration file is absent. | The running engine is using that configuration or the module completed work. |
| Local selected-input evidence | Where supplied, received selected inputs since module start and the receipt age at the engine snapshot. | Expected execution cadence, complete source coverage, detection quality, or downstream delivery. |
| Hosted Events by module | Among loaded results in the selected period, records matched an existing module category. Some results may have no matching category. | The catalog, current module settings, module execution, or a complete history of every connected machine. |

## Quiet, empty and unknown are different

- **No selected samples:** the local reply explicitly reports zero selected samples for that module in its reported scope. Do not read this as zero underlying activity.
- **Summary not reported / evidence unknown:** the local reply omitted the summary or its information cannot establish the result, including inconsistent receipt-time information. This is not a measured zero. Receipt age, when available, is measured at the engine snapshot, not continuously from the time you view it.
- **No loaded events have a timestamp in the selected period:** the hosted view has no eligible loaded results for that period. This does not establish what happened outside the loaded results.
- **No loaded events match a listed module category:** some results were loaded, but none match the listed mapping. This does not mean every module was disabled or failed.
- **Loaded events with a matching category:** the displayed count is of matching loaded rows in that period. It is not a per-module execution count.

For example, these fictional observations can coexist without contradiction:

| Fictional observation | Reading |
|---|---|
| Built-in catalog: 16 listed | The application lists definitions. |
| Sample module: configured on | Its effective local configuration is enabled. |
| Sample module: no selected samples | The selected-input summary reported zero samples in its own scope. |
| Hosted overview: no matching category | Loaded events in that selected period did not match a listed category. |

These four observations use different evidence and denominators. Do not add or subtract the counts, infer an all-clear, or substitute missing data with zero. There is no independently measured detector execution or health result in this example.

Return to the [project overview](../README.md). For the separate meaning of a saved file's output count and timestamp, see [reading a saved report](dashboard-migration.md#read-an-already-saved-report).
