"""Reproduce the full-size evidence and shared-state boundaries with synthetic records."""

import json
from pathlib import Path
import time
import unittest
from unittest.mock import patch

from m2_support import World, ROOT
from security_runtime.common import Blocked, canonical, sha256
from security_runtime.controller import selected_tree
from security_assessment.checklist_runtime import ChecklistReview
from security_assessment.dependencies import inventory, normalize


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.world=World()
        self.addCleanup(self.world.close)
        self.store=self.world.state
        self.control=ChecklistReview(self.store,ROOT)

    def test_other_project_history_cannot_block_or_leak_into_report(self):
        self.control.create(self.world.spec)
        with self.store.transaction() as tx:
            for name in ('demo','unrelated'):
                tx.put('traffic-authority',name,{'assessment':name,'spec':{'deployment':name}})
            for index in range(4098):
                name='demo' if index==4097 else 'unrelated'
                tx.put('traffic-operation','req-'+str(index),{'authorization':name,'started_at':10,
                       'status':'uncertain','route':name})
            tx.put('pipeline-operation','mine',{'assessment':'demo','result':{'outcome':'failed'}})
        result=self.control.execution_report('demo')
        report=json.loads(Path(result['private_report']).read_bytes())
        self.assertEqual([a['operation'] for a in report['traffic_attempts']],['req-4097'])
        self.assertEqual([a['id'] for a in report['observations']],['mine'])
        self.assertNotIn('unrelated',str(report))
        with self.store.transaction() as tx:
            tx.connection.execute("UPDATE records SET mac='bad' WHERE kind='traffic-operation' AND id='req-4097'")
        with self.assertRaises(Blocked):self.control.execution_report('demo')

    def test_large_verified_worker_output_round_trips_and_rejects_tampering(self):
        packages={'node_modules/lib'+str(i):{'version':'1.0.0'} for i in range(9500)}
        lock=canonical({'lockfileVersion':3,'packages':packages})
        selected=inventory(lock)
        scan={'SchemaVersion':2,'Results':[{'Target':'package-lock.json','Type':'npm',
              'Packages':[{'Name':c['name'],'Version':c['version']} for c in selected['components']]}]}
        value=normalize(scan,selected,'1.2.3',{})
        raw=canonical(value)
        self.assertGreater(len(raw),4*1024**2)
        self.assertLess(len(raw),8*1024**2)
        (self.world.target/'package-lock.json').write_bytes(lock)
        self.world.spec['source']['files']=['package-lock.json']
        self.control.create(self.world.spec)
        path=self.store.root/'op-owned.output'
        path.write_bytes(raw)
        metadata=self.store.root/'objects'/'db-source'/'db'
        metadata.mkdir(parents=True)
        (metadata/'metadata.json').write_bytes(b'{}')
        operation={'component':'worker','interpreter':'python','entrypoint':'scripts/c2_worker.py',
                   'arguments':[],'max_output_bytes':8*1024**2}
        bindings={'runtime':'runtime','head':'head','worker':'worker','trivy':'trivy','trivy-db':'db-source'}
        with self.store.transaction() as tx:
            tx.put('run','run',{'authorization':'scope','bindings':bindings})
            tx.put('authorization','scope',{'revoked':False,'manifest':{'package-lock.json':sha256(lock)},
                   'spec':{'components':['worker','trivy','trivy-db'],'limits':{'expires_at':time.time()+300},
                           'operations':[operation],'root':str(self.world.target)}})
            tx.put('operation','op-owned',{'run':'run','status':'completed','authorization':'scope',
                   'specification':operation,'finished_at':time.time(),'result':{'exit_code':0,'bytes':len(raw),'sha256':sha256(raw)}})
        # Isolate output retention from external tool resolution. Use real file, digest,
        # authority, input capture, report generation and authenticated SQLite records.
        with patch.object(self.control.traffic,'controller') as controller,patch.object(self.control.traffic,'fresh_head'), \
                patch('security_assessment.checklist_runtime.validate_metadata',return_value={}):
            controller.candidate.side_effect={'worker':{'kind':'tool','manifest':selected_tree(ROOT,['scripts'])},
                'trivy':{'manifest':{'trivy':'fixture'},'resolved':{'identity':{'label':'v1.2.3'}}},
                'db-source':{'resolved':{'identity':{'published_at':time.time()}}}}.__getitem__
            controller.source.side_effect={'trivy':{'repository':'aquasecurity/trivy'},
                                           'trivy-db':{'provider':'trivy-db-oci'}}.__getitem__
            controller.check_current.side_effect=lambda name:{'fixture':name}
            result=self.control.offline('demo','op-owned','c2')
        self.assertEqual(result['outcome'],'satisfied')
        report=Path(self.control.execution_report('demo')['private_report'])
        self.assertEqual(json.loads(report.read_bytes())['observations'][0]['evidence'],value)
        saved=report.read_bytes()
        path.write_bytes(b'{}')
        with self.assertRaises(Blocked):self.control.execution_report('demo')
        self.assertEqual(report.read_bytes(),saved)
