from __future__ import annotations
IOS_STATES=['S0','S1','S2','S3','S4','S5','S6','S7']
MAC_STATES=['M0','M1','M2','M3','M4','M5','M6','M7','M8']
STATE_DESCRIPTIONS={
'S0':'installed never launched','S1':'first launch','S2':'authenticated','S3':'sensitive workflow','S4':'logout','S5':'relaunch','S6':'reboot','S7':'reinstall',
'M0':'artifact supplied','M1':'pre-install baseline','M2':'installed never launched','M3':'first launch','M4':'authenticated/sensitive workflow','M5':'logout/relaunch','M6':'reboot','M7':'uninstall','M8':'reinstall/upgrade/downgrade'}
def validate_state(platform,state):
 allowed=IOS_STATES if platform=='ios' else MAC_STATES if platform=='macos' else []
 if state not in allowed:raise ValueError(f'{state} invalid for {platform}')
 return {'platform':platform,'state':state,'description':STATE_DESCRIPTIONS[state]}
